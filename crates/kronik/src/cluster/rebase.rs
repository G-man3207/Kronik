//! Member-only rebase transport. A failed RPC is never a vote or a decision.
use super::*;
use kronik_sched::{RebaseCommand, RebaseOp};
use prost::Message;

pub(super) const PATH: &str = "/rebase";

#[derive(Clone, Message)]
struct Answer {
    #[prost(bool, optional, tag = "1")]
    result: Option<bool>,
    #[prost(string, tag = "2")]
    code: String,
    #[prost(string, tag = "3")]
    message: String,
}

pub(super) fn send(link: &Link, cmd: RebaseCommand) -> BoxFuture<'static, Result<bool, ApiError>> {
    let (member, tls) = (link.member.clone(), link.links.client_config());
    let (running, tokens, data) = (
        link.running.clone(),
        link.prerequisites.tokens.clone(),
        link.data.clone(),
    );
    Box::pin(async move {
        if running.node(cmd.shard).is_some() {
            return apply(&member, &running, &tokens, &data, member.id, None, cmd).await;
        }
        let bytes = call_shard(&member, tls, cmd.shard, PATH, cmd, Some(REQUEST_TIMEOUT)).await?;
        let answer = Answer::decode(bytes)
            .map_err(|e| ApiError::new(ErrorCode::Unavailable, e.to_string()))?;
        answer.result.ok_or_else(|| {
            ApiError::new(
                ErrorCode::parse(&answer.code).unwrap_or(ErrorCode::Unavailable),
                answer.message,
            )
        })
    })
}

pub(super) async fn serve(
    member: &Member,
    running: &Running,
    tokens: &Arc<TokenCopy>,
    data: &Path,
    from: NodeId,
    sender: Option<BlobFrom>,
    body: Bytes,
) -> anyhow::Result<(u16, Bytes)> {
    let cmd = RebaseCommand::decode(body)?;
    let answer = match apply(member, running, tokens, data, from, sender, cmd).await {
        Ok(result) => Answer {
            result: Some(result),
            ..Default::default()
        },
        Err(e) => Answer {
            code: e.code.as_str().into(),
            message: e.message,
            ..Default::default()
        },
    };
    Ok((200, Bytes::from(answer.encode_to_vec())))
}

async fn apply(
    member: &Member,
    running: &Running,
    tokens: &Arc<TokenCopy>,
    data: &Path,
    from: NodeId,
    sender: Option<BlobFrom>,
    cmd: RebaseCommand,
) -> Result<bool, ApiError> {
    let node = running.node(cmd.shard).ok_or_else(superseded)?;
    let execution = node.local_operator_authority()?;
    if cmd.op == RebaseOp::Resolve as i32 {
        if cmd.shard != 0 || led_term(member).is_none() {
            return Err(superseded());
        }
        return node.receive_rebase(cmd, execution).await;
    }
    let current = || {
        let status = member.status();
        if cmd.shard == 0 || status.term != cmd.term || !coordinator::live(&status, from) {
            return Err(superseded());
        }
        Ok(())
    };
    current()?;
    let authority = if cmd.token.is_empty() {
        execution
    } else {
        tokens.authority(&cmd.token, kronik_api::auth::Scope::Promote, execution)?
    };
    let metas = blobs::metas(cmd.blobs());
    let _lease = if let (Some(store), false) = (node.blob_store(), metas.is_empty()) {
        let get = sender.map(|f| move |m: &kronik_blob::BlobMeta, at: u64| f(m, at));
        Some(
            blobs::bring(store, data, metas, get)
                .await
                .map_err(|e| ApiError::new(ErrorCode::Unavailable, e))?,
        )
    } else {
        None
    };
    current()?;
    node.receive_rebase(cmd, authority).await
}
