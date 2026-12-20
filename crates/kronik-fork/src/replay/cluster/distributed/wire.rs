use super::*;
use prost::{Message, Oneof};

pub(super) const MAX_BODY: usize = 64 << 20;

pub(super) fn encode(message: &impl Message) -> Result<Vec<u8>, ReplayError> {
    if message.encoded_len() > MAX_BODY {
        return Err(unavailable("cluster replay transfer exceeds 64 MiB"));
    }
    Ok(message.encode_to_vec())
}

pub(super) fn decode<T: Message + Default>(body: &[u8]) -> Result<T, ReplayError> {
    if body.len() > MAX_BODY {
        return Err(unavailable("cluster replay transfer exceeds 64 MiB"));
    }
    T::decode(body).map_err(|_| unavailable("invalid cluster replay transfer"))
}

#[derive(Message)]
pub(super) struct Request {
    #[prost(uint32, tag = "1")]
    pub version: u32,
    #[prost(uint64, tag = "2")]
    pub leader: u64,
    #[prost(uint64, tag = "3")]
    pub term: u64,
    #[prost(uint64, tag = "4")]
    pub member: u64,
    #[prost(bytes, tag = "5")]
    pub attempt: Vec<u8>,
    #[prost(string, optional, tag = "6")]
    pub token: Option<String>,
    #[prost(string, tag = "7")]
    pub fork: String,
    #[prost(bytes, tag = "8")]
    pub manifest: Vec<u8>,
    #[prost(string, tag = "9")]
    pub engine: String,
    #[prost(message, repeated, tag = "10")]
    pub proposed: Vec<Component>,
    #[prost(bool, tag = "11")]
    pub no_pii: bool,
    #[prost(bool, tag = "12")]
    pub sealing: bool,
    #[prost(bytes, tag = "13")]
    pub privacy: Vec<u8>,
    #[prost(bytes, optional, tag = "14")]
    pub secrets: Option<Vec<u8>>,
    #[prost(bool, repeated, tag = "15")]
    pub blobs: Vec<bool>,
    #[prost(uint32, repeated, tag = "16")]
    pub shards: Vec<u32>,
    #[prost(uint32, tag = "17")]
    pub lane: u32,
    #[prost(uint32, tag = "18")]
    pub width: u32,
    #[prost(bool, tag = "19")]
    pub local: bool,
    #[prost(enumeration = "Purpose", optional, tag = "20")]
    pub purpose: Option<i32>,
    #[prost(double, tag = "21")]
    pub sample: f64,
}

#[derive(Message)]
pub(super) struct Component {
    #[prost(string, tag = "1")]
    pub name: String,
    #[prost(uint32, tag = "2")]
    pub schema: u32,
    #[prost(bytes, tag = "3")]
    pub bytes: Vec<u8>,
}

#[derive(Message)]
pub(super) struct Reply {
    #[prost(bytes, tag = "1")]
    pub request: Vec<u8>,
    #[prost(message, repeated, tag = "2")]
    pub continuous: Vec<Output>,
    #[prost(message, repeated, tag = "3")]
    pub isolated: Vec<Overlay>,
    #[prost(message, optional, tag = "4")]
    pub dependency: Option<Dependency>,
}

#[derive(Message)]
pub(super) struct Dependency {
    #[prost(uint32, tag = "1")]
    pub from: u32,
    #[prost(uint32, tag = "2")]
    pub to: u32,
}

#[derive(Message)]
pub(super) struct Overlay {
    #[prost(string, tag = "1")]
    pub root: String,
    #[prost(message, repeated, tag = "2")]
    pub shards: Vec<Turns>,
}

#[derive(Message)]
pub(super) struct Turns {
    #[prost(message, repeated, tag = "1")]
    pub turns: Vec<ForkTurn>,
}

#[derive(Message)]
pub(super) struct Output {
    #[prost(uint32, tag = "1")]
    pub shard: u32,
    #[prost(message, repeated, tag = "2")]
    pub turns: Vec<ForkTurn>,
    #[prost(uint64, repeated, tag = "3")]
    pub skipped: Vec<Lsn>,
    #[prost(message, repeated, tag = "4")]
    pub journal: Vec<Change>,
    #[prost(string, tag = "5")]
    pub state: String,
}

#[derive(Message)]
pub(in crate::replay::cluster) struct Change {
    #[prost(uint64, tag = "1")]
    pub after: Lsn,
    #[prost(oneof = "Action", tags = "2, 3, 4")]
    pub action: Option<Action>,
}

#[derive(Oneof)]
pub(in crate::replay::cluster) enum Action {
    #[prost(message, tag = "2")]
    Ack(pb::OutboxDelivered),
    #[prost(message, tag = "3")]
    Finish(Box<Finish>),
    #[prost(uint64, tag = "4")]
    Erase(Lsn),
}

#[derive(Message)]
pub(in crate::replay::cluster) struct Finish {
    #[prost(message, required, tag = "1")]
    pub input: pb::MessageInput,
    #[prost(message, required, tag = "2")]
    pub actor: pb::ActorRef,
    #[prost(bool, tag = "3")]
    pub committed: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oversized_jobs_and_results_fail_before_transfer() {
        let component = Component {
            bytes: vec![0; MAX_BODY + 1],
            ..Default::default()
        };
        assert!(
            matches!(encode(&component), Err(ReplayError::Unavailable(message)) if message.contains("64 MiB"))
        );
        assert!(
            matches!(decode::<Reply>(&component.bytes), Err(ReplayError::Unavailable(message)) if message.contains("64 MiB"))
        );
    }

    #[test]
    fn the_member_requires_an_explicit_principal_and_unambiguous_assignment() {
        let mut request = Request {
            version: VERSION,
            engine: kronik_runtime::ENGINE_VERSION.into(),
            attempt: vec![1; 16],
            purpose: Some(Purpose::Propose as i32),
            sample: 0.5,
            shards: vec![0],
            ..Default::default()
        };
        assert!(Work::decode(&request.encode_to_vec()).is_err());
        request.token = Some("operator".into());
        assert!(
            matches!(Work::decode(&request.encode_to_vec()).map(|w| w.principal()), Ok(Principal::Token(name)) if name == "operator")
        );
        for purpose in [None, Some(-1)] {
            request.purpose = purpose;
            assert!(Work::decode(&request.encode_to_vec()).is_err());
        }
        request.purpose = Some(Purpose::Propose as i32);
        for sample in [0.0, -0.5, 1.1, f64::NAN] {
            request.sample = sample;
            assert!(Work::decode(&request.encode_to_vec()).is_err());
        }
        request.sample = 1.0;
        request.local = true;
        assert!(Work::decode(&request.encode_to_vec()).is_err());
        request.local = false;
        request.shards.push(0);
        assert!(Work::decode(&request.encode_to_vec()).is_err());
        request.width = 2;
        request.shards.pop();
        assert!(Work::decode(&request.encode_to_vec()).is_err());
    }
}
