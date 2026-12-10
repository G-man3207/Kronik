//! Fixed Firecracker backend. The daemon never downloads tools or grants a VMM
//! the daemon's filesystem/network namespace. The launcher runs before threads.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use kronik_core::env::{Env, Process, ProcessSpec, Stdio};
use kronik_guest_init::GuestConfig;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use crate::microvm_assets::Assets;

pub(crate) const DATA_BYTES: u64 = 1 << 30;
/// The two files of a full snapshot in the VMM's `out` directory. The daemon
/// makes them, empty, before the VMM starts; they are the only files there
/// that the VMM can write (see `sys::jail_mounts`).
pub(crate) const SNAPSHOT_MEMORY: &str = "checkpoint.mem";
pub(crate) const SNAPSHOT_STATE: &str = "checkpoint.state";
/// Guest RAM is separate from VMM threads, device state and mapped metadata.
/// Calibration is a required real-KVM conformance result, not a guest quota.
pub(crate) const VMM_OVERHEAD: u64 = 128 << 20;
const CONTROL_TIMEOUT: Duration = Duration::from_secs(10);
const LAUNCH_SCHEMA: &str = "kronik.microvm-launch/v1";
const MAX_LAUNCH: u64 = 32 * 1024;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Resources {
    pub vcpus: u8,
    pub guest_mib: u32,
    pub host_bytes: u64,
}

impl Resources {
    pub fn new(cpu_millis: u32, memory_bytes: u64) -> Result<Self, String> {
        if !(10..=32_000).contains(&cpu_millis) {
            return Err("microvm CPU must be between 0.01 and 32 CPUs".into());
        }
        let requested = cpu_millis.div_ceil(1000);
        // Firecracker accepts one vCPU, or an even number. The cgroup still
        // enforces the caller's exact milliCPU quota, not the rounded topology.
        let vcpus = if requested == 1 {
            1
        } else {
            requested.next_multiple_of(2)
        };
        let guest_mib = u32::try_from(memory_bytes >> 20)
            .map_err(|_| "microvm RAM exceeds Firecracker's MiB range")?;
        if guest_mib < 128 {
            return Err("microvm memory must be at least 128Mi of guest RAM".into());
        }
        let host_bytes = (u64::from(guest_mib) << 20)
            .checked_add(VMM_OVERHEAD)
            .ok_or("microvm RAM plus VMM overhead overflows")?;
        Ok(Self {
            vcpus: vcpus as u8,
            guest_mib,
            host_bytes,
        })
    }
}

/// Typed inputs to the single-purpose, single-threaded child launcher. No shell,
/// ambient environment, arbitrary bind list or arbitrary executable is accepted.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Launch {
    schema: String,
    root: PathBuf,
    cgroup: String,
    cpu_millis: u32,
    memory_bytes: u64,
    firecracker: PathBuf,
    kernel: PathBuf,
    initrd: PathBuf,
    rootfs: PathBuf,
    data: PathBuf,
    output: PathBuf,
    parent_pid: u32,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    cgroup: String,
}

struct Unspawned(PathBuf);
impl Drop for Unspawned {
    fn drop(&mut self) {
        if !self.0.as_os_str().is_empty() {
            crate::sys::detach_jail_root(&self.0.join("jail"));
            let _ = fs::remove_dir_all(&self.0);
        }
    }
}

/// The drop-in that gives the root service's daemon the cgroup leaf a microVM
/// needs. The root unit is the one of v0.4.0 and delegates no cgroup (a
/// delegation would move where an existing installation's gVisor sandboxes
/// get their cgroups), so a host that runs microVMs adds this itself. The
/// nonroot service has the same by design. `DelegateSubgroup=` is new in
/// systemd 254; older versions ignore it with a warning and leave the daemon
/// in the unit's own cgroup, which `kronik doctor` then reports. The
/// operations guide shows the same text (a test keeps them equal).
pub const ROOT_LEAF_DROPIN: &str = "[Service]\nDelegate=yes\nDelegateSubgroup=daemon\n";
/// Where the guide puts the drop-in.
pub const ROOT_LEAF_DROPIN_PATH: &str = "/etc/systemd/system/kronik.service.d/microvm.conf";
/// The first sentence of the refusal and of the warning.
pub const ROOT_LEAF_NEED: &str = "microVM actors need the daemon in a delegated cgroup leaf, which the root service's unit does not give it";

/// What to do about [`ROOT_LEAF_NEED`].
pub fn root_leaf_advice() -> String {
    format!(
        "Add `Delegate=yes` and `DelegateSubgroup=daemon` under [Service] in a drop-in such as \
         {ROOT_LEAF_DROPIN_PATH} (systemd 254 or newer; the operations guide has the whole \
         file), run `systemctl daemon-reload` and restart kronik.service. Or use isolation gvisor."
    )
}

/// Whether the daemon is where a microVM's cgroup goes: the root service must
/// run in the leaf of its delegated cgroup (a direct root `serve` never makes
/// one: it could be an unrelated shell's cgroup), the nonroot service moved
/// itself into one before it could start foreign actors.
pub fn require_leaf(
    privilege: &crate::manager::Privilege,
    own_cgroup: io::Result<String>,
) -> Result<(), String> {
    use crate::manager::Privilege;
    match privilege {
        Privilege::Root => match own_cgroup {
            Ok(cgroup) if cgroup.ends_with("/daemon") => Ok(()),
            Ok(cgroup) => Err(format!("{ROOT_LEAF_NEED} (the daemon runs in {cgroup})")),
            Err(e) => Err(format!(
                "{ROOT_LEAF_NEED} (the daemon's cgroup is unreadable: {e})"
            )),
        },
        Privilege::Userns { .. } | Privilege::Unavailable(_) => Ok(()),
    }
}

/// The names of the VMM's sockets, `api.sock` and `vsock.sock`, are in a
/// directory the VMM can write: a compromised VMM can replace either with a
/// link to any socket the daemon can reach, and the daemon connects with its
/// own authority. It only sends fixed bytes, so no use is known, but the
/// peer must be the VMM and not what the VMM chose. So after every connect
/// the peer, as the kernel recorded it when the socket was set to listen
/// (`SO_PEERCRED`, in the daemon's PID namespace), must be a process of this
/// VM's own cgroup, which holds the launcher and the VMM and nothing else.
/// The check fails closed: a peer without a process id, a `/proc` entry that
/// cannot be read (a process that ended and whose pid was reused between the
/// connect and the read reads as another cgroup or as none) and a different
/// cgroup are all refusals.
async fn require_vm_peer(
    env: &Env,
    socket: &tokio::net::UnixStream,
    cgroup: &str,
) -> Result<(), String> {
    let credentials = socket
        .peer_cred()
        .map_err(|e| format!("reading the peer of the VMM socket: {e}"))?;
    // The VMM runs as this daemon's own identity.
    if credentials.uid() != crate::sys::euid() {
        return Err(format!(
            "the peer of the VMM socket runs as user {}, not as this daemon's {}",
            credentials.uid(),
            crate::sys::euid()
        ));
    }
    // No pid means a listener outside this PID namespace: not the VMM.
    let pid = credentials
        .pid()
        .filter(|pid| *pid > 0)
        .ok_or("the peer of the VMM socket has no process id in this PID namespace")?;
    let theirs = env
        .blocking("foreign-vm-peer", move || {
            fs::read_to_string(format!("/proc/{pid}/cgroup"))
        })
        .await
        .ok_or("the peer check was dropped")?
        .map_err(|e| format!("reading the cgroup of the VMM socket's peer {pid}: {e}"))?;
    if peer_is_in(&theirs, cgroup) {
        Ok(())
    } else {
        Err(format!(
            "the peer of the VMM socket (process {pid}) is not in the VM's cgroup"
        ))
    }
}

/// Why a connection to one of the VMM's sockets did not come about.
pub(crate) enum Dial {
    /// Nothing is listening yet (the VMM is still starting): try again.
    Unavailable(String),
    /// What is there is not the VMM's socket: a link, a file, another user's
    /// socket, a listener that is not in the VM's cgroup. Never retried.
    Refused(String),
}

impl Dial {
    pub(crate) fn into_message(self) -> String {
        match self {
            Dial::Unavailable(why) | Dial::Refused(why) => why,
        }
    }
}

/// Connects to the socket `socket` of the VMM, with every check that its name
/// being the VMM's to choose calls for. The entry is opened without following a
/// link and must be a socket of this daemon's user ([`crate::sys::open_socket_entry`]);
/// the connection is made to the inode that was checked, through
/// `/proc/self/fd`, so that a link planted in the meantime is never followed and
/// no other socket sees a connection; and the listener must be in the VM's own
/// cgroup ([`require_vm_peer`]), before a byte is sent.
pub(crate) async fn connect_vmm_socket(
    env: &Env,
    socket: &Path,
    cgroup: &str,
) -> Result<tokio::net::UnixStream, Dial> {
    let (Some(dir), Some(name)) = (socket.parent(), socket.file_name().and_then(|n| n.to_str()))
    else {
        return Err(Dial::Refused(format!(
            "{} is not the path of a VMM socket",
            socket.display()
        )));
    };
    let (dir, name) = (dir.to_owned(), name.to_owned());
    let entry = env
        .blocking("foreign-vm-socket-entry", move || {
            crate::sys::open_socket_entry(&dir, &name, crate::sys::euid())
        })
        .await
        .ok_or_else(|| Dial::Refused("the socket check was dropped".into()))?;
    let entry = entry.map_err(|e| {
        let why = format!("the VMM socket {}: {e}", socket.display());
        if e.kind() == io::ErrorKind::NotFound {
            Dial::Unavailable(why)
        } else {
            Dial::Refused(why)
        }
    })?;
    let stream = tokio::net::UnixStream::connect(crate::sys::fd_path(&entry))
        .await
        .map_err(|e| Dial::Unavailable(format!("connecting to {}: {e}", socket.display())))?;
    require_vm_peer(env, &stream, cgroup)
        .await
        .map_err(Dial::Refused)?;
    Ok(stream)
}

/// Whether the text of a `/proc/<pid>/cgroup` puts the process in `cgroup`
/// (the same form as `Vm::cgroup`: the unified hierarchy's path, which is
/// relative to the reader's cgroup namespace, as the daemon's own is).
fn peer_is_in(proc_cgroup: &str, cgroup: &str) -> bool {
    let ours = cgroup.trim_end_matches('/');
    !ours.is_empty()
        && proc_cgroup
            .lines()
            .find_map(|line| line.strip_prefix("0::"))
            .is_some_and(|theirs| theirs.trim_end_matches('/') == ours)
}

/// A directory that is removed, with everything in it, when the guard
/// drops: an unfinished stage or copy must not leave a half-written tree
/// behind. An empty path means the directory was taken over, and nothing
/// is removed.
pub(crate) struct RemoveDirOnDrop(pub(crate) PathBuf);

impl RemoveDirOnDrop {
    /// Creates `path` as a new mode-0700 directory; fails if it exists.
    pub(crate) fn create(path: PathBuf) -> io::Result<Self> {
        use std::os::unix::fs::DirBuilderExt as _;
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }
}

impl Drop for RemoveDirOnDrop {
    fn drop(&mut self) {
        if !self.0.as_os_str().is_empty() {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
}

/// The reason in a Firecracker error response (`{"fault_message": "..."}`),
/// printable and short: it is written into an error that the operator reads.
fn fault_message(body: &[u8]) -> Option<String> {
    let value: Value = serde_json::from_slice(body).ok()?;
    let text = value.get("fault_message")?.as_str()?;
    let clean: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(300)
        .collect();
    let clean = clean.trim();
    (!clean.is_empty()).then(|| clean.to_owned())
}

/// Setup validates an installed tool bundle before granting the service KVM.
pub fn validate_tools(directory: &Path) -> Result<(), String> {
    let assets = Assets::load(directory)?;
    assets.require_exec_mount()
}

/// The launcher's directories: created through the shared private custody,
/// and then refused if they are not real directories — a symlink would
/// point the VMM's custody elsewhere.
fn private_dir(path: &Path) -> io::Result<()> {
    crate::layout::private_dir(path)?;
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(io::Error::other(
            "microVM directory is not a real directory",
        ));
    }
    Ok(())
}

/// Opens the snapshot file `name` of the VMM's `output` directory for the
/// daemon, to read it or to empty it: without following a link or blocking on
/// a FIFO, and only if it is a regular file with one link. The VMM cannot
/// replace it (its `out` is read-only and the file a mount of its own); the
/// daemon does not rely on that.
pub(crate) fn snapshot_file(output: &Path, name: &str, write: bool) -> io::Result<File> {
    use std::os::unix::fs::MetadataExt as _;
    let file = OpenOptions::new()
        .read(!write)
        .write(write)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(output.join(name))?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.nlink() != 1 {
        return Err(io::Error::other(format!(
            "the VMM's {name} is not a regular file with one link"
        )));
    }
    Ok(file)
}

/// Empties both snapshot files of `output`, which frees their space.
pub(crate) fn empty_snapshot(output: &Path) -> io::Result<()> {
    for name in [SNAPSHOT_MEMORY, SNAPSHOT_STATE] {
        snapshot_file(output, name, true)?.set_len(0)?;
    }
    Ok(())
}

/// The guest kernel's command line. Every word is the kernel's own parameter
/// (`Documentation/admin-guide/kernel-parameters.txt`): `console=ttyS0` is the
/// serial console, `reboot=k` and `panic=1` end the VM on a reboot request or
/// a panic (as in Firecracker's `DEFAULT_KERNEL_CMDLINE`), `pci=off` because
/// the machine has no PCI bus, `nomodule` disables module loading (spelt
/// `nomodule`, as in Firecracker's default: the kernel has no `nomodules`),
/// and `init=/init` is the guest init of the initramfs. It stays last: the
/// kernel hands a word it does not know, and that has no `=`, to init as an
/// argument (`unknown_bootoption` in `init/main.c`), but the handler of
/// `init=` drops the ones that came before it (`init_setup`), so a stray word
/// is harmless before `init=` and would reach init after it. Firecracker
/// appends only parameters that the kernel consumes (`root=`, `ro`,
/// `virtio_mmio.device=`).
pub(crate) const BOOT_ARGS: &str = "console=ttyS0 reboot=k panic=1 pci=off nomodule init=/init";

/// Internal CLI entry point. The executable has not started a runtime or logger.
/// A failed jail is fatal: there is no unjailed Firecracker fallback.
#[allow(clippy::disallowed_methods)] // Only the already jailed, threadless child execs.
pub fn launch(manifest: &Path) -> io::Result<()> {
    // Whatever the daemon left open, a descriptor on a host path included, is
    // not the launcher's: on a root installation a leaked descriptor is the
    // authority of root. Only the standard three stay (the log is on 1 and 2).
    crate::sys::close_descriptors(3, u32::MAX);
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(manifest)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > MAX_LAUNCH || metadata.mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "invalid private microVM launch manifest",
        ));
    }
    let launch: Launch = serde_json::from_reader(file.take(MAX_LAUNCH + 1)).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid microVM launch manifest",
        )
    })?;
    if launch.schema != LAUNCH_SCHEMA
        || launch.parent_pid == 0
        || launch.cpu_millis == 0
        || launch.memory_bytes < VMM_OVERHEAD
        || [
            &launch.root,
            &launch.firecracker,
            &launch.kernel,
            &launch.initrd,
            &launch.rootfs,
            &launch.data,
            &launch.output,
        ]
        .iter()
        .any(|p| !p.is_absolute())
        || manifest.parent() != launch.root.parent()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid microVM launch inputs",
        ));
    }
    let root = fs::symlink_metadata(&launch.root)?;
    if !root.is_dir()
        || root.file_type().is_symlink()
        || root.uid() != metadata.uid()
        || root.mode() & 0o077 != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "microVM jail ownership changed",
        ));
    }
    crate::sys::jail_microvm(&crate::sys::MicrovmJail {
        root: &launch.root,
        cgroup: &launch.cgroup,
        cpu_millis: launch.cpu_millis,
        memory_bytes: launch.memory_bytes,
        firecracker: &launch.firecracker,
        kernel: &launch.kernel,
        initrd: &launch.initrd,
        rootfs: &launch.rootfs,
        data: &launch.data,
        output: &launch.output,
        parent_pid: launch.parent_pid,
    })?;
    // The last step before the VMM: no io_uring (see `deny_io_uring`).
    crate::sys::deny_io_uring()?;
    // Exec is intentionally confined to this already jailed, threadless child.
    Err(std::process::Command::new("/firecracker")
        .args(["--api-sock", "/api.sock"])
        .env_clear()
        .exec())
}

/// Live API endpoint and its independently supervised process. Drop never
/// pretends to stop the process; the actor/copy cleanup path kills and reaps it.
pub(crate) struct Vm {
    pub child: Arc<dyn Process>,
    pub root: PathBuf,
    pub output: PathBuf,
    pub cgroup: String,
    api: PathBuf,
    resources: Resources,
    restore: bool,
}

/// Resolve the same OCI process already validated for the other backends.
pub(crate) fn guest_config(spec: &[u8], port: u16, name: &str) -> Result<GuestConfig, String> {
    #[derive(Deserialize)]
    struct Spec {
        process: GuestProcess,
    }
    #[derive(Deserialize)]
    struct GuestProcess {
        args: Vec<String>,
        env: Vec<String>,
        cwd: String,
        user: User,
        capabilities: Capabilities,
    }
    #[derive(Deserialize)]
    struct User {
        uid: u32,
        gid: u32,
    }
    #[derive(Deserialize)]
    struct Capabilities {
        bounding: Vec<String>,
    }
    let spec: Spec = serde_json::from_slice(spec).map_err(|_| "invalid resolved OCI process")?;
    let process = spec.process;
    let config = GuestConfig {
        schema: kronik_guest_init::SCHEMA.into(),
        args: process.args,
        env: process.env,
        cwd: process.cwd,
        uid: process.user.uid,
        gid: process.user.gid,
        port,
        hostname: name.into(),
        capabilities: process.capabilities.bounding,
    };
    config.validate().map_err(|e| e.to_string())?;
    Ok(config)
}

pub(crate) struct Start<'a> {
    pub assets: &'a Assets,
    pub root: &'a Path,
    pub output: &'a Path,
    pub rootfs: &'a Path,
    pub data: &'a Path,
    pub config: &'a GuestConfig,
    pub cgroup: &'a str,
    pub cpu_millis: u32,
    pub memory_bytes: u64,
    pub log: &'a Path,
    /// Restored backing files are private copies retained in `output` for the
    /// VM's full lifetime; pruning the original checkpoint cannot remove them.
    pub restore: bool,
}

impl Vm {
    pub async fn spawn(env: &Env, start: Start<'_>) -> Result<Arc<Self>, String> {
        let resources = Resources::new(start.cpu_millis, start.memory_bytes)?;
        start.config.validate().map_err(|e| e.to_string())?;
        crate::microvm_sys::kvm()
            .map_err(|e| format!("KVM_UNAVAILABLE: {e}; use isolation gvisor on this host"))?;
        let parent = start.root.parent().ok_or("microVM jail has no parent")?;
        private_dir(
            parent
                .parent()
                .ok_or("microVM launcher has no runtime root")?,
        )
        .map_err(|e| e.to_string())?;
        fs::create_dir(parent)
            .map_err(|e| format!("creating a new private microVM launcher directory: {e}"))?;
        let mut unspawned = Unspawned(parent.to_path_buf());
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700))
            .map_err(|e| e.to_string())?;
        crate::checkpoint::write_private(
            &parent.join(".state.tmp"),
            &serde_json::to_vec(&State {
                cgroup: start.cgroup.into(),
            })
            .map_err(|_| "encoding microVM ownership state")?,
        )
        .map_err(|e| e.to_string())?;
        fs::rename(parent.join(".state.tmp"), parent.join("state.json"))
            .map_err(|e| e.to_string())?;
        File::open(parent)
            .and_then(|f| f.sync_all())
            .map_err(|e| e.to_string())?;
        if start.root.exists() {
            return Err("stale microVM jail must be cleaned after its process exits".into());
        }
        private_dir(start.root).map_err(|e| e.to_string())?;
        if start.root.file_name() != Some(std::ffi::OsStr::new("jail")) {
            return Err("a microVM jail root is named `jail`".into());
        }
        crate::sys::mount_jail_root(start.root).map_err(|e| e.to_string())?;
        private_dir(&start.root.join("dev")).map_err(|e| e.to_string())?;
        private_dir(&start.root.join("out")).map_err(|e| e.to_string())?;
        private_dir(start.output).map_err(|e| e.to_string())?;
        for name in [SNAPSHOT_MEMORY, SNAPSHOT_STATE] {
            crate::checkpoint::write_private(&start.output.join(name), &[])
                .map_err(|e| e.to_string())?;
        }
        for name in [
            "firecracker",
            "vmlinux",
            "initrd",
            "root.ext4",
            "data.ext4",
            "dev/kvm",
        ] {
            crate::checkpoint::write_private(&start.root.join(name), &[])
                .map_err(|e| e.to_string())?;
        }
        let initrd = parent.join("initrd.cpio");
        let manifest = parent.join("launch.json");
        write_initrd(&initrd, &start.assets.guest_init, start.config).map_err(|e| e.to_string())?;
        let launch = Launch {
            schema: LAUNCH_SCHEMA.into(),
            root: start.root.to_path_buf(),
            cgroup: start.cgroup.into(),
            cpu_millis: start.cpu_millis,
            memory_bytes: resources.host_bytes,
            firecracker: start.assets.firecracker.clone(),
            kernel: start.assets.kernel.clone(),
            initrd: initrd.clone(),
            rootfs: start.rootfs.to_path_buf(),
            data: start.data.to_path_buf(),
            output: start.output.to_path_buf(),
            parent_pid: std::process::id(),
        };
        let bytes = serde_json::to_vec(&launch).map_err(|e| e.to_string())?;
        crate::checkpoint::write_private(&manifest, &bytes).map_err(|e| e.to_string())?;
        let output = Stdio::Log {
            path: start.log.to_path_buf(),
            max_bytes: crate::logs::ROTATE_BYTES,
        };
        let child = env
            .procs
            .spawn(ProcessSpec {
                // The running image, even if the file was replaced by an
                // upgrade or deleted since the daemon started.
                program: PathBuf::from("/proc/self/exe"),
                args: vec![
                    "foreign".into(),
                    "launch-microvm".into(),
                    manifest.display().to_string(),
                ],
                env: vec![],
                cwd: None,
                stdout: output.clone(),
                stderr: output,
            })
            .await
            .map_err(|e| format!("starting microVM launcher: {e}"))?;
        let vm = Arc::new(Self {
            child,
            root: start.root.to_path_buf(),
            output: start.output.to_path_buf(),
            cgroup: start.cgroup.into(),
            api: start.root.join("api.sock"),
            resources,
            restore: start.restore,
        });
        unspawned.0.clear();
        Ok(vm)
    }

    /// The actor/copy owns cleanup before the first boot-protocol await.
    pub async fn boot(&self, env: &Env) -> Result<(), String> {
        let vm = self;
        let resources = self.resources;
        let parent = self.root.parent().ok_or("microVM jail has no parent")?;
        let initrd = parent.join("initrd.cpio");
        let manifest = parent.join("launch.json");
        let booted = env
            .timeout(Duration::from_secs(15), async {
                // The launcher exits at once when its jail cannot be built, and
                // the API socket then never appears: say so, with how it
                // exited, instead of waiting out the 15 seconds.
                loop {
                    tokio::select! {
                        biased;
                        status = self.child.wait() => {
                            return Err(format!(
                                "the microVM launcher exited before the VMM's API was ready ({})",
                                crate::supervisor::describe_exit(status)
                            ));
                        }
                        connected = connect_vmm_socket(env, &vm.api, &vm.cgroup) => {
                            match connected {
                                // The probe sends nothing; the checks were made.
                                Ok(_) => break,
                                Err(Dial::Unavailable(_)) => {}
                                Err(Dial::Refused(why)) => return Err(why),
                            }
                        }
                    }
                    env.clock.sleep(Duration::from_millis(20)).await;
                }
                if self.restore {
                    vm.put(
                        env,
                        "/snapshot/load",
                        json!({
                            "snapshot_path":"/out/restore.state",
                            "mem_backend":{"backend_type":"File","backend_path":"/out/restore.mem"},
                            "resume_vm":true
                        }),
                    )
                    .await
                } else {
                    vm.put(
                        env,
                        "/machine-config",
                        json!({"vcpu_count":resources.vcpus,"mem_size_mib":resources.guest_mib}),
                    )
                    .await?;
                    vm.put(
                        env,
                        "/boot-source",
                        json!({"kernel_image_path":"/vmlinux","initrd_path":"/initrd",
                    "boot_args":BOOT_ARGS}),
                    )
                    .await?;
                    vm.put(
                        env,
                        "/drives/root",
                        json!({"drive_id":"root","path_on_host":"/root.ext4","is_root_device":true,
                    "is_read_only":true,"cache_type":"Writeback","io_engine":"Sync"}),
                    )
                    .await?;
                    vm.put(
                        env,
                        "/drives/data",
                        json!({"drive_id":"data","path_on_host":"/data.ext4","is_root_device":false,
                    "is_read_only":false,"cache_type":"Writeback","io_engine":"Sync"}),
                    )
                    .await?;
                    vm.put(
                        env,
                        "/vsock",
                        json!({"guest_cid":3,"uds_path":"/vsock.sock"}),
                    )
                    .await?;
                    vm.put(env, "/actions", json!({"action_type":"InstanceStart"}))
                        .await
                }
            })
            .await;
        // No unencrypted environment remains in a host bootstrap file.
        let _ = fs::remove_file(&initrd);
        let _ = fs::remove_file(&manifest);
        match booted {
            Ok(result) => result,
            Err(_) => Err("microVM boot exceeded 15 seconds".into()),
        }
    }

    async fn request(
        env: &Env,
        api: &Path,
        cgroup: &str,
        method: &str,
        path: &str,
        value: Value,
    ) -> Result<(), String> {
        use bytes::Bytes;
        use http_body_util::{BodyExt as _, Full, Limited};
        let body = serde_json::to_vec(&value).map_err(|_| "encoding microVM control request")?;
        let request = http::Request::builder()
            .method(method)
            .uri(path)
            .header("host", "localhost")
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(body)))
            .map_err(|_| "invalid microVM control request")?;
        env.timeout(CONTROL_TIMEOUT, async {
            let socket = connect_vmm_socket(env, api, cgroup)
                .await
                .map_err(Dial::into_message)?;
            let (mut sender, connection) = hyper::client::conn::http1::Builder::new()
                .max_buf_size(8192)
                .handshake(hyper_util::rt::TokioIo::new(socket))
                .await
                .map_err(|e| e.to_string())?;
            let deadline = env.clone();
            env.spawn("foreign-vm-control", async move {
                let _ = deadline.timeout(CONTROL_TIMEOUT, connection).await;
            });
            let response = sender
                .send_request(request)
                .await
                .map_err(|e| e.to_string())?;
            let status = response.status().as_u16();
            // Firecracker always keeps HTTP connections alive. Hyper finishes
            // the 204/body framing without waiting for transport EOF.
            let body = Limited::new(response.into_body(), 8192)
                .collect()
                .await
                .map_err(|_| "microVM control response was invalid or exceeded 8KiB")?
                .to_bytes();
            if status == 204 || status == 200 {
                Ok(())
            } else {
                // An error response is `{"fault_message": "..."}`: the reason
                // is what a first bring-up needs to see.
                let why = fault_message(&body)
                    .map(|why| format!(": {why}"))
                    .unwrap_or_default();
                Err(format!(
                    "Firecracker {method} {path} failed (status {status}){why}"
                ))
            }
        })
        .await
        .map_err(|_| "microVM control request timed out".to_owned())?
    }

    async fn put(&self, env: &Env, path: &str, value: Value) -> Result<(), String> {
        Self::request(env, &self.api, &self.cgroup, "PUT", path, value).await
    }

    pub async fn pause(&self, env: &Env, paused: bool) -> Result<(), String> {
        Self::request(
            env,
            &self.api,
            &self.cgroup,
            "PATCH",
            "/vm",
            json!({"state":if paused {"Paused"} else {"Resumed"}}),
        )
        .await
    }

    pub async fn snapshot(&self, env: &Env) -> Result<(), String> {
        self.put(
            env,
            "/snapshot/create",
            json!({"snapshot_type":"Full","snapshot_path":format!("/out/{SNAPSHOT_STATE}"),
            "mem_file_path":format!("/out/{SNAPSHOT_MEMORY}"),"sync_snapshot_files":true}),
        )
        .await
    }

    pub async fn shutdown(&self, env: &Env) -> Result<(), String> {
        env.timeout(CONTROL_TIMEOUT, async {
            let mut socket = crate::bridge::vsock(
                env,
                &self.root.join("vsock.sock"),
                &self.cgroup,
                kronik_guest_init::CONTROL_PORT,
            )
            .await?;
            socket
                .write_all(kronik_guest_init::STOP)
                .await
                .map_err(|e| e.to_string())?;
            let mut reply = [0; kronik_guest_init::STOP_OK.len()];
            socket
                .read_exact(&mut reply)
                .await
                .map_err(|e| e.to_string())?;
            if reply.as_slice() != kronik_guest_init::STOP_OK {
                return Err("invalid guest stop acknowledgement".into());
            }
            Ok(())
        })
        .await
        .map_err(|_| "guest stop request timed out")?
    }

    /// Signaling the owned cgroup does not contend with the supervisor's
    /// pending Process::wait mutex. A missing group has already been reaped.
    pub async fn kill(&self, env: &Env) -> Result<(), String> {
        kill_group(env, &self.cgroup).await
    }

    /// Empties the snapshot files: they stay, as the VMM's jail binds them.
    pub fn discard_snapshot(&self) -> io::Result<()> {
        empty_snapshot(&self.output)
    }

    /// Called only after reap: namespace mounts and guest writes have ended.
    pub fn remove_files(&self) -> io::Result<()> {
        remove_jail(&self.root, &self.output, &self.cgroup)
    }
}

/// Kills every process of a VM's cgroup and waits until it is empty.
async fn kill_group(env: &Env, cgroup: &str) -> Result<(), String> {
    let group = crate::sys::cgroup_dir(cgroup);
    let target = group.clone();
    env.blocking("foreign-vm-kill", move || {
        // An empty group has nothing to kill, and a kernel before 5.14 has
        // no `cgroup.kill` to write.
        match fs::read_to_string(target.join("cgroup.procs")) {
            Ok(pids) if pids.trim().is_empty() => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            _ => {}
        }
        match fs::write(target.join("cgroup.kill"), "1") {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    })
    .await
    .ok_or("microVM kill task dropped")?
    .map_err(|e| e.to_string())?;
    let deadline = env.clock.monotonic() + CONTROL_TIMEOUT;
    loop {
        let target = group.clone();
        let exited = env
            .blocking("foreign-vm-reap-group", move || {
                match fs::read_to_string(target.join("cgroup.procs")) {
                    Ok(pids) => Ok(pids.trim().is_empty()),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(true),
                    Err(e) => Err(e),
                }
            })
            .await
            .ok_or("microVM group wait task dropped")?
            .map_err(|e| e.to_string())?;
        if exited {
            return Ok(());
        }
        if env.clock.monotonic() >= deadline {
            return Err("microVM cgroup did not exit; backing files retained".into());
        }
        env.clock.sleep(Duration::from_millis(20)).await;
    }
}

/// Removes a VM's jail directory, output and cgroup; refuses a busy group.
fn remove_jail(root: &Path, output: &Path, cgroup: &str) -> io::Result<()> {
    let group = crate::sys::cgroup_dir(cgroup);
    match fs::read_to_string(group.join("cgroup.procs")) {
        Ok(pids) if !pids.trim().is_empty() => {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "microVM still has live processes",
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    if let Some(parent) = root.parent()
        && parent.exists()
    {
        crate::sys::detach_jail_root(root);
        fs::remove_dir_all(parent)?;
    }
    if output.exists() {
        fs::remove_dir_all(output)?;
    }
    let group = crate::sys::cgroup_dir(cgroup);
    match fs::remove_dir(group) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Removes what a VM left at `root`, `output` and `cgroup`, after it has
/// killed the whole cgroup and waited until it was empty: the VMM is not the
/// launcher process the daemon waits for, and can still be running or
/// exiting when the launcher has been reaped. An actor's cleanup and the
/// next start of its name both call it, also a new `Actor`'s after a
/// declaration change, so a start removes what an earlier cleanup could not,
/// and never starts a second VMM beside the first.
pub(crate) async fn reclaim(
    env: &Env,
    root: &Path,
    output: &Path,
    cgroup: &str,
) -> Result<(), String> {
    kill_group(env, cgroup).await?;
    let (root, output, cgroup) = (root.to_path_buf(), output.to_path_buf(), cgroup.to_owned());
    env.blocking("foreign-vm-cleanup", move || {
        remove_jail(&root, &output, &cgroup)
    })
    .await
    .ok_or("microVM cleanup task dropped")?
    .map_err(|e| e.to_string())
}

/// The instances `cleanup_stale` could not reclaim: each one's directory name
/// under the runtime root, with its cgroup once its ownership state named
/// this instance's (`None`: no cgroup of it can be trusted to kill).
pub(crate) type Kept = Vec<(String, Option<String>)>;

/// Recover only this daemon's fixed VMM roots after its run-directory lock is
/// acquired. Killing a cgroup avoids PID reuse and never needs a runtime binary.
/// Returns how many it removed and those it kept; only a runtime root it
/// cannot list is an error.
pub(crate) async fn cleanup_stale(
    env: &Env,
    runtime: &Path,
    parent: &str,
) -> Result<(usize, Kept), String> {
    let (mut removed, mut kept) = (0, Vec::new());
    let entries = match fs::read_dir(runtime) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok((0, kept)),
        Err(e) => return Err(e.to_string()),
    };
    for entry in entries {
        let entry = entry.map_err(|e| e.to_string())?;
        let directory = entry.path();
        // An entry that is not one of ours is left alone and reported: the
        // run directory is the operator's too, and one stray file must not
        // keep every other sandbox from being cleaned up and started.
        let Some((name, suffix)) = entry
            .file_name()
            .to_str()
            .and_then(|name| {
                let (kind, length) = if name.starts_with("kronik-foreign-") {
                    ("kronik-foreign-", 32)
                } else {
                    ("kronik-copy-", 16)
                };
                let suffix = name.strip_prefix(kind)?;
                (suffix.len() == length && suffix.bytes().all(|b| b.is_ascii_hexdigit()))
                    .then(|| (name.to_owned(), suffix.to_owned()))
            })
            .filter(|_| {
                fs::symlink_metadata(&directory)
                    .map(|m| m.is_dir())
                    .unwrap_or(false)
            })
        else {
            tracing::warn!(
                path = %directory.display(),
                "leaving an entry that is not a Kronik microVM runtime directory"
            );
            continue;
        };
        // One instance that fails is kept and reported, and the sweep goes
        // on: every later one is still killed and removed (#1499).
        let mut owned = None;
        match stale_instance(env, &directory, &name, &suffix, parent, &mut owned).await {
            Ok(gone) => removed += usize::from(gone),
            Err(error) => {
                tracing::error!(
                    instance = name,
                    %error,
                    "recovering a leftover microVM failed; its jail and backing files are retained"
                );
                kept.push((name, owned));
            }
        }
    }
    Ok((removed, kept))
}

/// Kills and removes one instance directory of `cleanup_stale`: `false` when
/// it was an interrupted staging directory. Sets `owned` to its cgroup once
/// its ownership state names this instance's.
async fn stale_instance(
    env: &Env,
    directory: &Path,
    name: &str,
    suffix: &str,
    parent: &str,
    owned: &mut Option<String>,
) -> Result<bool, String> {
    let state = directory.join("state.json");
    let state = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(state)
    {
        Ok(file) => {
            let metadata = file.metadata().map_err(|e| e.to_string())?;
            if !metadata.is_file() || metadata.len() > 1024 {
                return Err("invalid VMM ownership state type or size".into());
            }
            serde_json::from_reader::<_, State>(file.take(1025))
                .map_err(|_| "invalid VMM ownership state")?
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            // The durable state precedes child creation. Only its private
            // staging file can exist when publication was interrupted.
            if fs::read_dir(directory)
                .map_err(|e| e.to_string())?
                .any(|e| match e {
                    Ok(e) => e.file_name() != ".state.tmp",
                    Err(_) => true,
                })
            {
                return Err(
                    "VMM runtime has no durable ownership state; retained for diagnosis".into(),
                );
            }
            crate::sys::detach_jail_root(&directory.join("jail"));
            fs::remove_dir_all(directory).map_err(|e| e.to_string())?;
            return Ok(false);
        }
        Err(e) => return Err(e.to_string()),
    };
    let child = state
        .cgroup
        .strip_prefix(parent)
        .and_then(|p| p.strip_prefix('/'))
        .filter(|p| !p.is_empty() && !p.contains('/') && *p != "." && *p != "..")
        .ok_or("VMM ownership cgroup escapes this daemon")?;
    let expected = if name.starts_with("kronik-foreign-") {
        name.to_owned()
    } else {
        format!("copy-{suffix}")
    };
    if child != expected {
        return Err("VMM ownership state names another sandbox's cgroup".into());
    }
    *owned = Some(state.cgroup.clone());
    let group = crate::sys::cgroup_dir(&state.cgroup);
    if group.exists() {
        let members = fs::read_to_string(group.join("cgroup.procs")).map_err(|e| e.to_string())?;
        if !members.trim().is_empty() {
            fs::write(group.join("cgroup.kill"), "1").map_err(|e| e.to_string())?;
        }
        let deadline = env.clock.monotonic() + Duration::from_secs(10);
        loop {
            let members =
                fs::read_to_string(group.join("cgroup.procs")).map_err(|e| e.to_string())?;
            if members.trim().is_empty() {
                break;
            }
            if env.clock.monotonic() >= deadline {
                return Err("owned VMM did not exit; retaining its jail and backing files".into());
            }
            env.clock.sleep(Duration::from_millis(20)).await;
        }
        fs::remove_dir(group).map_err(|e| e.to_string())?;
    }
    crate::sys::detach_jail_root(&directory.join("jail"));
    fs::remove_dir_all(directory).map_err(|e| e.to_string())?;
    Ok(true)
}

/// Minimal uncompressed newc archive: no host device creation and no guest
/// image mutation. Byte values from the guest environment are never formatted
/// into errors or process arguments.
fn write_initrd(path: &Path, init: &Path, config: &GuestConfig) -> io::Result<()> {
    config.validate()?;
    let manifest =
        serde_json::to_vec(config).map_err(|_| io::Error::other("encoding guest manifest"))?;
    if manifest.len() > kronik_guest_init::MAX_MANIFEST_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "guest manifest exceeds 128KiB",
        ));
    }
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    let mut input = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(init)?;
    let length = input.metadata()?.len();
    if length > 32 << 20 || !input.metadata()?.is_file() {
        return Err(io::Error::other("invalid static guest init size or type"));
    }
    let mut bytes = Vec::with_capacity(length as usize);
    input.read_to_end(&mut bytes)?;
    cpio_entry(&mut output, "init", 0o100755, &bytes, 0, 0)?;
    cpio_entry(&mut output, "config.json", 0o100600, &manifest, 0, 0)?;
    cpio_entry(&mut output, "dev", 0o040755, &[], 0, 0)?;
    cpio_entry(&mut output, "dev/console", 0o020600, &[], 5, 1)?;
    cpio_entry(&mut output, "TRAILER!!!", 0, &[], 0, 0)?;
    output.sync_all()
}

fn cpio_entry(
    out: &mut File,
    name: &str,
    mode: u32,
    bytes: &[u8],
    major: u32,
    minor: u32,
) -> io::Result<()> {
    let size =
        u32::try_from(bytes.len()).map_err(|_| io::Error::other("initramfs entry too large"))?;
    let header = format!(
        "070701{:08x}{mode:08x}{:08x}{:08x}{:08x}{:08x}{size:08x}{:08x}{:08x}{major:08x}{minor:08x}{:08x}{:08x}",
        0,
        0,
        0,
        1,
        0,
        0,
        0,
        name.len() + 1,
        0
    );
    out.write_all(header.as_bytes())?;
    out.write_all(name.as_bytes())?;
    out.write_all(&[0])?;
    for _ in 0..((4 - (110 + name.len() + 1) % 4) % 4) {
        out.write_all(&[0])?;
    }
    out.write_all(bytes)?;
    for _ in 0..((4 - bytes.len() % 4) % 4) {
        out.write_all(&[0])?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::test_support::child_text;

    #[test]
    fn the_root_service_needs_the_drop_in_for_microvms_and_the_nonroot_one_has_its_leaf() {
        use crate::manager::Privilege;
        let ok = |cgroup: &str| Ok(cgroup.to_owned());
        let root = Privilege::Root;
        assert!(super::require_leaf(&root, ok("/system.slice/kronik.service/daemon")).is_ok());
        // `/` in a private cgroup namespace is a leaf only when it says so.
        assert!(super::require_leaf(&root, ok("/daemon")).is_ok());
        for cgroup in [
            "/system.slice/kronik.service",
            "/",
            "/user.slice/session-3.scope",
        ] {
            let why = super::require_leaf(&root, ok(cgroup)).unwrap_err();
            assert!(why.starts_with("microVM actors need"), "{why}");
            assert!(why.contains(cgroup), "{why}");
        }
        let unreadable = super::require_leaf(&root, Err(std::io::Error::other("no cgroup")));
        assert!(unreadable.unwrap_err().contains("unreadable"));
        // The nonroot daemon made its leaf before it got a privilege.
        let userns = Privilege::Userns {
            cgroup: "/system.slice/kronik.service".into(),
        };
        assert!(super::require_leaf(&userns, ok("/system.slice/kronik.service/daemon")).is_ok());
        assert!(super::require_leaf(&Privilege::Unavailable("x".into()), ok("/")).is_ok());
    }

    use super::*;

    /// Pins the command line to the exact text, so that an edit is noticed.
    /// The module switch is `nomodule`: it is how the kernel documents it
    /// (`kernel-parameters.txt`: "nomodule  Disable module load", defined by
    /// `core_param(nomodule, ...)` in `kernel/module/main.c`) and how
    /// Firecracker v1.17.0's `DEFAULT_KERNEL_CMDLINE` spells it
    /// (`src/vmm/src/vmm_config/boot_source.rs`).
    #[test]
    fn the_kernel_command_line_is_pinned() {
        assert_eq!(
            BOOT_ARGS,
            "console=ttyS0 reboot=k panic=1 pci=off nomodule init=/init"
        );
        // A word without `=` that the kernel does not know reaches init as an
        // argument unless `init=` follows it; `nomodule` is the one boolean
        // parameter used. `init=` must stay the last word.
        for word in BOOT_ARGS.split(' ') {
            assert!(word.contains('=') || word == "nomodule", "{word}");
        }
        assert_eq!(BOOT_ARGS.split(' ').next_back(), Some("init=/init"));
        assert!(!BOOT_ARGS.contains("nomodules"));
    }

    #[test]
    fn resources_keep_quota_separate_from_supported_guest_topology() {
        let low = Resources::new(10, (128 << 20) + 17).unwrap();
        assert_eq!(
            low,
            Resources {
                vcpus: 1,
                guest_mib: 128,
                host_bytes: (128 << 20) + VMM_OVERHEAD
            }
        );
        assert_eq!(Resources::new(2001, 512 << 20).unwrap().vcpus, 4);
        assert_eq!(Resources::new(32000, 512 << 20).unwrap().vcpus, 32);
        assert!(Resources::new(32001, 512 << 20).is_err());
        assert!(Resources::new(1000, (128 << 20) - 1).is_err());
        assert!(Resources::new(1000, u64::MAX).is_err());
    }

    #[tokio::test]
    async fn a_keepalive_204_completes_without_waiting_for_eof() {
        let directory = tempfile::tempdir().unwrap();
        let api = directory.path().join("api.sock");
        let listener = tokio::net::UnixListener::bind(&api).unwrap();
        let env = Env::real(tokio::runtime::Handle::current());
        let (release, held) = tokio::sync::oneshot::channel::<()>();
        let server = env.spawn("test-vm-control", async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut headers = Vec::new();
            while !headers.ends_with(b"\r\n\r\n") {
                headers.push(socket.read_u8().await.unwrap());
                assert!(headers.len() <= 8192);
            }
            socket
                .write_all(b"HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\n\r\n")
                .await
                .unwrap();
            let _ = held.await;
        });
        let result = env
            .timeout(
                Duration::from_millis(500),
                Vm::request(
                    &env,
                    &api,
                    &own_cgroup(),
                    "PUT",
                    "/machine-config",
                    json!({}),
                ),
            )
            .await;
        let _ = release.send(());
        assert!(matches!(result, Ok(Ok(()))), "{result:?}");
        assert_eq!(server.await, Some(()));
    }

    /// The fake VMM of these tests is the test process: its cgroup.
    fn own_cgroup() -> String {
        crate::sys::own_cgroup()
            .expect("these tests need a cgroup v2 host (a `0::` line in /proc/self/cgroup)")
    }

    #[test]
    fn a_peer_must_be_in_the_vms_own_cgroup() {
        let inside = "0::/system.slice/kronik.service/kronik-foreign-ab\n";
        let vm = "/system.slice/kronik.service/kronik-foreign-ab";
        assert!(peer_is_in(inside, vm));
        // v1 lines and other controllers do not count; only the unified entry does.
        assert!(peer_is_in(&format!("12:cpu:/x\n{inside}"), vm));
        assert!(!peer_is_in(
            "12:cpu:/system.slice/kronik.service/kronik-foreign-ab\n",
            vm
        ));
        // The daemon's own cgroup, a sibling, a child and a prefix are not the VM's.
        for other in [
            "0::/system.slice/kronik.service/daemon\n",
            "0::/system.slice/kronik.service\n",
            "0::/system.slice/kronik.service/kronik-foreign-ac\n",
            "0::/system.slice/kronik.service/kronik-foreign-ab/sub\n",
            "0::/system.slice/kronik.service/kronik-foreign-a\n",
            "0::/init.scope\n",
            "0::/\n",
            "",
        ] {
            assert!(!peer_is_in(other, vm), "{other:?}");
        }
        // A trailing slash is the same cgroup; an empty one is nothing.
        assert!(peer_is_in("0::/a/b/\n", "/a/b"));
        assert!(!peer_is_in("0::/\n", ""));
        assert!(!peer_is_in("0::/\n", "/"));
    }

    #[test]
    fn firecrackers_fault_message_is_extracted_printable_and_short() {
        let body = br#"{"fault_message":"Invalid request: The kernel file cannot be opened: No such file or directory (os error 2)"}"#;
        assert_eq!(
            fault_message(body).unwrap(),
            "Invalid request: The kernel file cannot be opened: No such file or directory (os error 2)"
        );
        // Control characters do not reach the log or the terminal.
        assert_eq!(
            fault_message(br#"{"fault_message":"a\u001b[31m\nred\tb"}"#).unwrap(),
            "a [31m red b"
        );
        // Long messages are cut, and anything else is no message at all.
        let long = format!(r#"{{"fault_message":"{}"}}"#, "x".repeat(1000));
        assert_eq!(fault_message(long.as_bytes()).unwrap().len(), 300);
        for none in [
            &b""[..],
            b"not json",
            br#"{"other":"x"}"#,
            br#"{"fault_message":7}"#,
            br#"{"fault_message":"  \n "}"#,
            br#"["fault_message"]"#,
        ] {
            assert_eq!(fault_message(none), None, "{none:?}");
        }
    }

    async fn serve_one(listener: tokio::net::UnixListener, reply: Vec<u8>) {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut headers = Vec::new();
        while !headers.ends_with(b"\r\n\r\n") {
            headers.push(socket.read_u8().await.unwrap());
        }
        // The request has a body: read what the headers promise.
        let text = String::from_utf8_lossy(&headers).to_ascii_lowercase();
        let length: usize = text
            .lines()
            .find_map(|l| l.strip_prefix("content-length: "))
            .and_then(|n| n.trim().parse().ok())
            .unwrap_or(0);
        let mut body = vec![0; length];
        socket.read_exact(&mut body).await.unwrap();
        socket.write_all(&reply).await.unwrap();
        socket.flush().await.unwrap();
        let _ = socket.shutdown().await;
    }

    #[tokio::test]
    async fn a_refused_request_says_why_firecracker_refused_it() {
        let directory = tempfile::tempdir().unwrap();
        let api = directory.path().join("api.sock");
        let listener = tokio::net::UnixListener::bind(&api).unwrap();
        let env = Env::real(tokio::runtime::Handle::current());
        let body = r#"{"fault_message":"Invalid request: the root drive is read-only"}"#;
        let reply = format!(
            "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes();
        let server = env.spawn("test-vm-control", serve_one(listener, reply));
        let error = Vm::request(
            &env,
            &api,
            &own_cgroup(),
            "PUT",
            "/drives/rootfs",
            json!({}),
        )
        .await
        .unwrap_err();
        assert_eq!(
            error,
            "Firecracker PUT /drives/rootfs failed (status 400): Invalid request: the root drive is read-only"
        );
        assert_eq!(server.await, Some(()));
    }

    #[tokio::test]
    async fn a_refusal_without_a_body_still_reports_the_status() {
        let directory = tempfile::tempdir().unwrap();
        let api = directory.path().join("api.sock");
        let listener = tokio::net::UnixListener::bind(&api).unwrap();
        let env = Env::real(tokio::runtime::Handle::current());
        let reply = b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n".to_vec();
        let server = env.spawn("test-vm-control", serve_one(listener, reply));
        let error = Vm::request(&env, &api, &own_cgroup(), "PATCH", "/vm", json!({}))
            .await
            .unwrap_err();
        assert_eq!(error, "Firecracker PATCH /vm failed (status 500)");
        assert_eq!(server.await, Some(()));
    }

    struct Exited(Option<i32>);
    impl Process for Exited {
        fn id(&self) -> Option<u32> {
            None
        }
        fn wait(&self) -> kronik_core::env::BoxFuture<'static, io::Result<Option<i32>>> {
            let status = self.0;
            Box::pin(async move { Ok(status) })
        }
        fn kill(&self) -> kronik_core::env::BoxFuture<'static, io::Result<()>> {
            Box::pin(async { Ok(()) })
        }
    }

    /// A launcher that is still running and never says otherwise.
    struct Running;
    impl Process for Running {
        fn id(&self) -> Option<u32> {
            None
        }
        fn wait(&self) -> kronik_core::env::BoxFuture<'static, io::Result<Option<i32>>> {
            Box::pin(std::future::pending())
        }
        fn kill(&self) -> kronik_core::env::BoxFuture<'static, io::Result<()>> {
            Box::pin(async { Ok(()) })
        }
    }

    #[tokio::test]
    async fn a_link_planted_for_the_socket_is_never_connected_to() {
        use std::os::unix::fs::symlink;
        let directory = tempfile::tempdir().unwrap();
        let jail = directory.path().join("jail");
        fs::create_dir(&jail).unwrap();
        let env = Env::real(tokio::runtime::Handle::current());
        let cgroup = own_cgroup();
        // Nothing there yet: the VMM is still starting.
        let api = jail.join("api.sock");
        assert!(matches!(
            connect_vmm_socket(&env, &api, &cgroup).await,
            Err(Dial::Unavailable(_))
        ));
        // A socket of the right user, in the right cgroup, is connected to.
        let listener = tokio::net::UnixListener::bind(&api).unwrap();
        assert!(connect_vmm_socket(&env, &api, &cgroup).await.is_ok());
        let (_stream, _) = listener.accept().await.unwrap();
        // Another cgroup is refused, and never retried.
        assert!(matches!(
            connect_vmm_socket(&env, &api, "/some/other/vm").await,
            Err(Dial::Refused(why)) if why.contains("not in the VM's cgroup")
        ));
        // The VMM replaces its socket by a link to a socket the daemon can
        // reach: refused before any connection, and that socket sees none.
        let other = directory.path().join("other.sock");
        let victim = tokio::net::UnixListener::bind(&other).unwrap();
        fs::remove_file(&api).unwrap();
        symlink(&other, &api).unwrap();
        assert!(matches!(
            connect_vmm_socket(&env, &api, &cgroup).await,
            Err(Dial::Refused(_))
        ));
        let accepted = env
            .timeout(Duration::from_millis(100), victim.accept())
            .await;
        assert!(accepted.is_err(), "the planted link was followed");
        // The boot probe stops at a refusal instead of waiting out its timeout.
        let vm = Vm {
            child: Arc::new(Running),
            root: jail.clone(),
            output: directory.path().join("out"),
            cgroup,
            api: api.clone(),
            resources: Resources::new(1000, 256 << 20).unwrap(),
            restore: false,
        };
        let started = env.clock.monotonic();
        let error = vm.boot(&env).await.unwrap_err();
        assert!(
            env.clock.monotonic() - started < Duration::from_secs(5),
            "{error}"
        );
        assert!(error.contains("VMM socket"), "{error}");
    }

    #[tokio::test]
    async fn a_launcher_that_exits_at_once_is_reported_without_waiting_for_the_api() {
        let directory = tempfile::tempdir().unwrap();
        let jail = directory.path().join("jail");
        fs::create_dir(&jail).unwrap();
        let env = Env::real(tokio::runtime::Handle::current());
        for (status, said) in [(Some(1), "exit status 1"), (None, "killed by a signal")] {
            let vm = Vm {
                child: Arc::new(Exited(status)),
                root: jail.clone(),
                output: directory.path().join("out"),
                cgroup: "/x/vm".into(),
                api: jail.join("api.sock"),
                resources: Resources::new(1000, 256 << 20).unwrap(),
                restore: false,
            };
            let started = env.clock.monotonic();
            let error = vm.boot(&env).await.unwrap_err();
            assert!(
                env.clock.monotonic() - started < Duration::from_secs(5),
                "{error}"
            );
            assert_eq!(
                error,
                format!("the microVM launcher exited before the VMM's API was ready ({said})")
            );
        }
    }

    #[tokio::test]
    async fn entries_that_are_not_ours_are_left_alone_and_do_not_stop_the_cleanup() {
        use std::os::unix::fs::symlink;
        let directory = tempfile::tempdir().unwrap();
        let run = directory.path();
        fs::write(run.join("stray-file"), b"x").unwrap();
        fs::create_dir(run.join("somebody-elses-directory")).unwrap();
        fs::create_dir(run.join("kronik-foreign-not-hex")).unwrap();
        fs::create_dir(run.join(format!("kronik-copy-{}", "a".repeat(15)))).unwrap();
        // Ours by name, but a link and a file: not real directories.
        symlink(
            directory.path(),
            run.join(format!("kronik-foreign-{}", "b".repeat(32))),
        )
        .unwrap();
        fs::write(run.join(format!("kronik-copy-{}", "c".repeat(16))), b"x").unwrap();
        // A real stale runtime directory with nothing durable in it.
        let stale = run.join(format!("kronik-copy-{}", "d".repeat(16)));
        fs::create_dir(&stale).unwrap();
        fs::write(stale.join(".state.tmp"), b"half").unwrap();
        let env = Env::real(tokio::runtime::Handle::current());
        let (removed, kept) = cleanup_stale(&env, run, "").await.unwrap();
        assert_eq!((removed, kept), (0, Vec::new()));
        assert!(!stale.exists(), "the stale runtime directory is removed");
        for kept in [
            "stray-file",
            "somebody-elses-directory",
            "kronik-foreign-not-hex",
        ] {
            assert!(run.join(kept).symlink_metadata().is_ok(), "{kept}");
        }
        assert!(
            run.join(format!("kronik-foreign-{}", "b".repeat(32)))
                .symlink_metadata()
                .is_ok()
        );
        // The link's target was not entered or removed.
        assert!(run.is_dir());
    }

    /// An instance whose state names a cgroup that is not its own is kept,
    /// with no cgroup to kill, and the sweep goes on: the valid instances
    /// beside it, in any `read_dir` order, are still killed and removed
    /// (#1499). The VMM of one of them, a `sleep` in a cgroup of the test's
    /// own, needs root and a writable cgroup2 tree; elsewhere that part says
    /// so, or fails under `KRONIK_FOREIGN_TESTS=require`.
    #[tokio::test]
    async fn stale_ownership_state_cannot_target_the_daemon_cgroup_or_stop_the_sweep() {
        use std::os::unix::process::ExitStatusExt as _;
        let directory = tempfile::tempdir().unwrap();
        let pid = std::process::id();
        let valid = [
            (format!("kronik-foreign-{pid:032x}"), String::new()),
            (
                format!("kronik-copy-{pid:016x}"),
                format!("/copy-{pid:016x}"),
            ),
            (
                format!("kronik-copy-{:016x}", pid + 1),
                format!("/copy-{:016x}", pid + 1),
            ),
        ]
        .map(|(id, cgroup)| {
            let cgroup = if cgroup.is_empty() {
                format!("/{id}")
            } else {
                cgroup
            };
            let state = serde_json::json!({ "cgroup": cgroup }).to_string();
            fs::create_dir_all(directory.path().join(&id).join("jail")).unwrap();
            crate::checkpoint::write_private(
                &directory.path().join(&id).join("state.json"),
                state.as_bytes(),
            )
            .unwrap();
            (id, cgroup)
        });
        // Made last, so tmpfs, which lists the newest entry first, has the
        // sweep meet it before the others.
        let bad = format!("kronik-foreign-{}", "a".repeat(32));
        let root = directory.path().join(&bad);
        fs::create_dir(&root).unwrap();
        crate::checkpoint::write_private(&root.join("state.json"), b"{\"cgroup\":\"/daemon\"}")
            .unwrap();
        let group = crate::sys::cgroup_dir(&valid[0].1);
        let mut vmm = match fs::create_dir(&group) {
            Ok(()) => {
                let vmm = std::process::Command::new("sleep")
                    .arg("60")
                    .spawn()
                    .unwrap();
                fs::write(group.join("cgroup.procs"), vmm.id().to_string()).unwrap();
                Some(vmm)
            }
            Err(error) => {
                assert!(
                    std::env::var("KRONIK_FOREIGN_TESTS").as_deref() != Ok("require"),
                    "KRONIK_FOREIGN_TESTS=require, but the test cannot make a cgroup: {error}"
                );
                eprintln!("no VMM in a cgroup: a cgroup of the test's own needs root ({error})");
                None
            }
        };
        let env = Env::real(tokio::runtime::Handle::current());
        let swept = cleanup_stale(&env, directory.path(), "").await;
        let status = vmm.as_mut().map(|vmm| {
            if swept.is_err() {
                let _ = vmm.kill();
            }
            vmm.wait().unwrap()
        });
        let _ = fs::remove_dir(&group);
        let (removed, kept) = swept.unwrap();
        assert_eq!(kept, [(bad, None)]);
        assert!(root.join("state.json").is_file());
        assert_eq!(removed, valid.len());
        for (id, _) in &valid {
            assert!(!directory.path().join(id).exists(), "{id}");
        }
        if let Some(status) = status {
            assert_eq!(status.signal(), Some(libc::SIGKILL));
        }
    }

    /// The VMM can outlive its launcher, and `remove_files` refuses its busy
    /// cgroup: the jail's directory that stays made every later `Vm::spawn`
    /// fail at `create_dir` (#1338). `reclaim` kills the group first. The
    /// busy group needs root and a writable cgroup2 tree; elsewhere it says
    /// so, or fails under `KRONIK_FOREIGN_TESTS=require`.
    #[tokio::test]
    async fn a_busy_cgroup_is_killed_before_its_jail_is_removed() {
        use std::os::unix::process::ExitStatusExt as _;
        let env = Env::real(tokio::runtime::Handle::current());
        let directory = tempfile::tempdir().unwrap();
        let parent = directory
            .path()
            .join(format!("kronik-foreign-{}", "a".repeat(32)));
        let (root, output) = (parent.join("jail"), directory.path().join("out"));
        let cgroup = format!("/kronik-test-{}", std::process::id());
        // Nothing left: every start finds nothing to do.
        reclaim(&env, &root, &output, &cgroup).await.unwrap();
        let group = crate::sys::cgroup_dir(&cgroup);
        if let Err(error) = fs::create_dir(&group) {
            assert!(
                std::env::var("KRONIK_FOREIGN_TESTS").as_deref() != Ok("require"),
                "KRONIK_FOREIGN_TESTS=require, but the test cannot make a cgroup: {error}"
            );
            eprintln!("skipped: a cgroup of the test's own needs root ({error})");
            return;
        }
        // The VMM, still running after its launcher was reaped.
        let mut vmm = std::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .unwrap();
        fs::write(group.join("cgroup.procs"), vmm.id().to_string()).unwrap();
        fs::create_dir_all(&root).unwrap();
        fs::create_dir(&output).unwrap();
        let busy = remove_jail(&root, &output, &cgroup).unwrap_err();
        assert_eq!(busy.kind(), io::ErrorKind::WouldBlock);
        let exists = fs::create_dir(&parent).unwrap_err();
        assert_eq!(exists.kind(), io::ErrorKind::AlreadyExists);
        let reclaimed = reclaim(&env, &root, &output, &cgroup).await;
        // A process leaves `cgroup.procs` just before it can be reaped.
        if reclaimed.is_err() {
            let _ = vmm.kill();
        }
        let status = vmm.wait().unwrap();
        let _ = fs::remove_dir(&group);
        reclaimed.unwrap();
        assert_eq!(status.signal(), Some(libc::SIGKILL));
        assert!(!parent.exists() && !output.exists() && !group.exists());
        fs::create_dir(&parent).unwrap();
    }

    #[test]
    fn initramfs_has_private_config_and_real_console_without_image_injection() {
        let dir = tempfile::tempdir().unwrap();
        let init = dir.path().join("guest-init");
        fs::write(&init, b"static-init").unwrap();
        let config = GuestConfig {
            schema: kronik_guest_init::SCHEMA.into(),
            args: vec!["/echo".into()],
            env: vec!["SECRET=never-log".into()],
            cwd: "/".into(),
            uid: 0,
            gid: 0,
            port: 8080,
            hostname: "echo".into(),
            capabilities: vec![],
        };
        let path = dir.path().join("initrd");
        write_initrd(&path, &init, &config).unwrap();
        let bytes = fs::read(&path).unwrap();
        let mut offset = 0;
        let mut names = Vec::new();
        while offset < bytes.len() {
            let header = &bytes[offset..offset + 110];
            assert_eq!(&header[..6], b"070701");
            let number = |field: usize| {
                u32::from_str_radix(
                    std::str::from_utf8(&header[6 + field * 8..14 + field * 8]).unwrap(),
                    16,
                )
                .unwrap()
            };
            let size = number(6) as usize;
            let length = number(11) as usize;
            let start = offset + 110;
            let name = std::str::from_utf8(&bytes[start..start + length - 1]).unwrap();
            if name == "config.json" {
                assert_eq!(number(1), 0o100600);
            }
            if name == "dev/console" {
                assert_eq!((number(1), number(9), number(10)), (0o020600, 5, 1));
            }
            names.push(name.to_string());
            offset = (start + length).next_multiple_of(4);
            if name == "config.json" {
                GuestConfig::parse(&bytes[offset..offset + size]).unwrap();
            }
            offset = (offset + size).next_multiple_of(4);
        }
        assert_eq!(
            names,
            ["init", "config.json", "dev", "dev/console", "TRAILER!!!"]
        );
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
        assert!(write_initrd(&path, &init, &config).is_err());
    }

    const SWEEP_CHILD: &str = "KRONIK_TEST_LAUNCHER_SWEEP";

    /// Whether this process has the descriptor open.
    fn descriptor_is_open(fd: i32) -> bool {
        fs::read_link(format!("/proc/self/fd/{fd}")).is_ok()
    }

    /// The helper process of the launcher sweep test: it holds descriptors of
    /// the kind a daemon leaves open, starts the launcher with a manifest that
    /// does not exist, and looks at what is left open. The sweep is the
    /// launcher's first act, so the refusal to read the manifest comes after it.
    #[test]
    #[ignore = "a helper process of the launcher sweep test"]
    fn launcher_sweep_child() {
        use std::os::fd::AsRawFd as _;
        if std::env::var_os(SWEEP_CHILD).is_none() {
            return;
        }
        // Not close-on-exec, and with room between them.
        let held: Vec<File> = (0..3).map(|_| File::open("/dev/null").unwrap()).collect();
        let fds: Vec<i32> = held.iter().map(File::as_raw_fd).collect();
        std::mem::forget(held);
        assert!(
            fds.iter().all(|fd| *fd >= 3 && descriptor_is_open(*fd)),
            "{fds:?}"
        );
        let error = launch(Path::new("/nonexistent/microvm-launch.json")).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound, "{error}");
        if let Some(fd) = fds.iter().find(|fd| descriptor_is_open(**fd)) {
            println!("descriptor {fd} survived the start of the launcher");
            std::process::exit(1);
        }
        // The standard three are the launcher's log and stay.
        if !(0..3).all(descriptor_is_open) {
            println!("a standard descriptor was closed");
            std::process::exit(1);
        }
        println!("launcher sweep ok");
        std::process::exit(0);
    }

    #[test]
    fn the_launcher_closes_every_descriptor_above_two_before_it_reads_anything() {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "microvm::tests::launcher_sweep_child",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(SWEEP_CHILD, "1")
            .output()
            .unwrap();
        let text = child_text(&out);
        assert!(
            out.status.success() && text.contains("launcher sweep ok"),
            "{text}"
        );
    }
}
