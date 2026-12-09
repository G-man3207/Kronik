use std::io::{self, Read, Seek, SeekFrom, Write};

use kronik_sdk::http::Request;
use kronik_sdk::prelude::*;
use kronik_sdk::{BlobError, BlobRef};
use serde_json::json;

struct Files;

fn remember(ctx: &Ctx, blob: &BlobRef) -> Result<(), Error> {
    ctx.state().set_json("kept", &(&blob.hash, blob.size))
}

fn held(ctx: &Ctx) -> Result<BlobRef, HandlerError> {
    let (hash, size) = ctx
        .state()
        .get_json("kept")?
        .ok_or_else(|| HandlerError::failed("no saved reference"))?;
    Ok(BlobRef { hash, size })
}

fn check_access<T>(result: Result<T, Error>, success: Output) -> Result<Output, HandlerError> {
    match result {
        Ok(_) => Ok(success),
        Err(Error::Blob(BlobError::NotHeld)) => Ok(Output::text(409, "BLOB_NOT_HELD")),
        Err(other) => Err(other.into()),
    }
}

fn io_error(error: io::Error) -> HandlerError {
    HandlerError::failed(error.to_string())
}

fn probe(mut reader: impl Read + Seek, whole: &[u8]) -> io::Result<serde_json::Value> {
    let mut buf = [0; 4093];
    let mut stream_matches = true;
    for expected in whole.chunks(buf.len()) {
        let chunk = &mut buf[..expected.len()];
        reader.read_exact(chunk)?;
        stream_matches &= chunk == expected;
    }
    stream_matches &= reader.read(&mut buf)? == 0;
    reader.seek(SeekFrom::Start((64 << 10) - 2))?;
    let mut boundary = [0; 4];
    reader.read_exact(&mut boundary)?;
    reader.seek(SeekFrom::End(1))?;
    let past_end = reader.read(&mut [0])?;
    Ok(json!({"stream_matches": stream_matches, "boundary": boundary, "past_end": past_end}))
}

fn response(blob: &BlobRef) -> Output {
    Output::http(HttpResponse::blob(200, blob, "application/octet-stream"))
}

impl Actor for Files {
    fn describe() -> Manifest {
        Manifest::new("files", 0)
            .route(Route::post("/files/{key}/{op}"))
            .route(Route::get("/files/{key}/{op}"))
            .capability("http:store.test")
    }

    fn message(ctx: &mut Ctx, incoming: Incoming) -> Result<Output, HandlerError> {
        let [blob] = incoming.msg.blobs() else {
            return Err(HandlerError::failed("expected one shared blob"));
        };
        ctx.blobs().retain(blob)?;
        remember(ctx, blob)?;
        Ok(Output::none())
    }

    fn http(ctx: &mut Ctx, req: HttpRequest) -> Result<Output, HandlerError> {
        let blobs = ctx.blobs();
        let op = req.param("op").unwrap_or_default();
        let body_blob = || {
            req.body_blob()
                .ok_or_else(|| HandlerError::failed("expected a blob body"))
        };
        match op {
            "info" => {
                let whole = req.read_body()?;
                let (range, stream) = if let Some(blob) = req.body_blob() {
                    let stream = probe(blobs.reader(blob), &whole).map_err(io_error)?;
                    (blobs.get(blob, 2, 4)?, Some(stream))
                } else {
                    (whole.iter().skip(2).take(4).copied().collect(), None)
                };
                Ok(Output::json(
                    200,
                    &json!({"size": whole.len(), "range": range, "stream": stream}),
                ))
            }
            "echo" => Ok(Output::http(HttpResponse::blob(
                200,
                body_blob()?,
                req.header("content-type")
                    .unwrap_or("application/octet-stream"),
            ))),
            "write" => {
                let mut writer = blobs.writer();
                for part in req.read_body()?.chunks(100_003) {
                    writer.write_all(part).map_err(io_error)?;
                }
                Ok(response(&writer.finish()?))
            }
            "quota" => {
                // Under the test's 1.5 MiB quota a frame of the write fails,
                // taking none of the caller's bytes: a retry fails again
                // rather than answer Ok(0), and puts that fail drop their
                // writers.
                let quota = |e: &Error| matches!(e, Error::Blob(BlobError::QuotaExceeded));
                let quota_io = |e: io::Error| {
                    e.get_ref()
                        .and_then(|e| e.downcast_ref::<Error>())
                        .is_some_and(quota)
                };
                let big = vec![0; 2 << 20];
                let mut writer = blobs.writer();
                let write = writer.write_all(&big).is_err_and(quota_io);
                let again = writer.write(&big[..100]).is_err_and(quota_io);
                let finish = writer.finish().is_err_and(|e| quota(&e));
                let puts = (0..65)
                    .filter(|_| blobs.put(&big).is_err_and(|e| quota(&e)))
                    .count();
                Ok(Output::json(
                    200,
                    &json!({"write": write, "again": again, "finish": finish, "puts": puts}),
                ))
            }
            "relay" => {
                let answer = ctx
                    .http()
                    .fetch(&Request::post("http://store.test/up").body_blob(body_blob()?))?;
                Ok(Output::http(HttpResponse::blob(
                    answer.status,
                    answer
                        .blob()
                        .ok_or_else(|| HandlerError::failed("expected a blob answer"))?,
                    "application/octet-stream",
                )))
            }
            "forged" => check_access(
                blobs.get(
                    &BlobRef {
                        hash: format!("b3:{}", "0".repeat(64)),
                        size: 10,
                    },
                    0,
                    1,
                ),
                Output::status(200),
            ),
            "keep" | "put" | "put-for" => {
                let blob = match (op, req.body_blob()) {
                    ("keep", Some(blob)) => {
                        blobs.retain(blob)?;
                        blob.clone()
                    }
                    ("put-for", _) => {
                        blobs.put_for(req.query_param("subject").as_deref(), req.body_bytes())?
                    }
                    _ => blobs.put(&req.read_body()?)?,
                };
                remember(ctx, &blob)?;
                Ok(Output::json(
                    200,
                    &json!({"hash": blob.hash, "size": blob.size}),
                ))
            }
            "kept" => {
                let blob = held(ctx)?;
                check_access(blobs.get(&blob, 0, 1), response(&blob))
            }
            "release" => check_access(blobs.release(&held(ctx)?), Output::status(204)),
            "share" => {
                let to = ActorRef::new("files", req.query_param("to").unwrap_or_default());
                ctx.send(&to, &Message::text("shared", "").blob(&held(ctx)?));
                Ok(Output::status(202))
            }
            _ => Ok(Output::status(404)),
        }
    }
}

kronik_sdk::export!(Files);
