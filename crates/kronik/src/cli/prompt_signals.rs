// POSIX sigaction and the async-signal-safe terminal operations need libc.
#![allow(unsafe_code)]

use std::io;

pub(super) struct Handler {
    signal: libc::c_int,
    previous: libc::sigaction,
}

pub(super) fn install(echo: bool) -> io::Result<[Handler; 3]> {
    // SAFETY: zero is valid for sigaction; the handler uses the one-argument signal ABI.
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction = if echo {
        cancel::<true> as *const () as libc::sighandler_t
    } else {
        cancel::<false> as *const () as libc::sighandler_t
    };
    action.sa_flags = libc::SA_RESETHAND;
    // SAFETY: sa_mask is writable and sigfillset initializes the whole set.
    unsafe { libc::sigfillset(&mut action.sa_mask) };
    let register = |signal| {
        // SAFETY: sigaction fills the zeroed output on success and retains neither pointer.
        unsafe {
            let mut previous = std::mem::zeroed();
            if libc::sigaction(signal, &action, &mut previous) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Handler { signal, previous })
        }
    };
    Ok([
        register(libc::SIGINT)?,
        register(libc::SIGTERM)?,
        register(libc::SIGHUP)?,
    ])
}

impl Drop for Handler {
    fn drop(&mut self) {
        // SAFETY: the saved action came from sigaction for this signal.
        unsafe { libc::sigaction(self.signal, &self.previous, std::ptr::null_mut()) };
    }
}

extern "C" fn cancel<const RESTORE_ECHO: bool>(signal: libc::c_int) {
    // SAFETY: only async-signal-safe calls and local data; tcgetattr fills tty before use.
    unsafe {
        let mut tty: libc::termios = std::mem::zeroed();
        libc::tcflush(libc::STDIN_FILENO, libc::TCIFLUSH);
        if RESTORE_ECHO
            && libc::tcgetattr(libc::STDIN_FILENO, &mut tty) == 0
            && tty.c_lflag & libc::ECHO == 0
        {
            tty.c_lflag |= libc::ECHO;
            libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &tty);
        }
        libc::raise(signal);
    }
}
