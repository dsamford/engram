//! What a host has `ai.text.embed` ask: a service outside the process, by its
//! specification, which is the library's own affair (`engram::embed`), or an
//! embedding function of the host's.
//!
//! What the library promises of an embedder — a thread that is not a
//! statement's, no lock held, a statement that stops waiting when it ends, a
//! close that has waited for the last call — is the library's
//! (`engram::embed`). What is here is what a C function needs besides: room
//! for its vectors and for its reason that this crate owns and gives the
//! length of, and what is made of what it wrote there.
//!
//! The room for the vectors is handed over full of a value that is not a
//! number, and a vector that holds one is refused: so a function that says it
//! succeeded and wrote too little is found out, not believed.

use std::sync::Arc;

use engram::embed::{MAX_DIMENSION, Provider, ProviderKey};
use engram::{EmbedError, Embedded, Embedder, Error, ErrorCode};

use super::consts;

/// Where texts are handed to the host: its function, as the ffi module holds
/// it.
pub(crate) trait Ask: Send + Sync + 'static {
    /// Fill `vectors`, one after another in the texts' order, or say in
    /// `message` why not. What it returns is `ENGRAM_OK` or an
    /// `ENGRAM_EMBED_*`.
    fn ask(&self, texts: &[String], vectors: &mut [f32], message: &mut [u8]) -> i32;
}

/// One of the embedders options hold.
#[derive(Clone)]
enum Kind {
    Own(Arc<dyn Embedder>),
    Service(Provider),
}

/// The embedders options hold, by name.
#[derive(Clone, Default)]
pub(crate) struct Named(Vec<(String, Kind)>);

/// The service `spec` describes, its credential handed over as `key_kind`
/// says.
pub(crate) fn service(spec: &str, key_kind: i32, key: &str) -> Result<Provider, Error> {
    let key = match key_kind {
        consts::ENGRAM_EMBED_KEY_NONE => return Provider::new(spec),
        consts::ENGRAM_EMBED_KEY_BEARER => ProviderKey::bearer(key),
        consts::ENGRAM_EMBED_KEY_CAPABILITY => ProviderKey::capability(key),
        consts::ENGRAM_EMBED_KEY_SECRET => ProviderKey::secret(key),
        other => {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                format!("{other} is no kind of credential: see the ENGRAM_EMBED_KEY_* constants"),
            ));
        }
    };
    Provider::with_key(spec, key)
}

impl std::fmt::Debug for Named {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list().entries(self.0.iter().map(|(name, _)| name)).finish()
    }
}

impl Named {
    /// Set `name` to `embedder`, or take it away.
    pub(crate) fn set(&mut self, name: &str, embedder: Option<Arc<dyn Embedder>>) {
        self.0.retain(|(had, _)| had != name);
        self.0.extend(embedder.map(|e| (name.to_string(), Kind::Own(e))));
    }

    /// Have a service asked by its name.
    pub(crate) fn ask(&mut self, service: Provider) {
        self.0.retain(|(had, _)| had != service.name());
        self.0.push((service.name().to_string(), Kind::Service(service)));
    }

    /// `options` with every one of them.
    pub(crate) fn over(&self, mut options: engram::Options) -> Result<engram::Options, Error> {
        for (name, embedder) in &self.0 {
            options = match embedder {
                Kind::Own(own) => options.embedder(name, Arc::clone(own))?,
                Kind::Service(service) => options.provider(service.clone()),
            };
        }
        Ok(options)
    }
}

struct HostEmbedder<A> {
    space: String,
    dimension: usize,
    host: A,
}

/// `host` as an embedder whose vectors have `dimension` coordinates and are
/// in `space`.
pub(crate) fn of_host(host: impl Ask, space: &str, dimension: u32) -> Result<Arc<dyn Embedder>, Error> {
    let coordinates = usize::try_from(dimension).unwrap_or(usize::MAX);
    if coordinates == 0 || coordinates > MAX_DIMENSION {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            format!("`dimension` is {dimension}: a vector has 1 to {MAX_DIMENSION} coordinates"),
        ));
    }
    Ok(Arc::new(HostEmbedder {
        space: space.to_string(),
        dimension: coordinates,
        host,
    }))
}

/// What the host wrote as its reason: up to its NUL, or all there is room for.
fn reason(message: &[u8], status: i32) -> String {
    let end = message.iter().position(|b| *b == 0).unwrap_or(message.len());
    if end == 0 {
        return format!("it answered {status} and gave no reason");
    }
    String::from_utf8_lossy(&message[..end]).into_owned()
}

impl<A: Ask> Embedder for HostEmbedder<A> {
    fn embed(&self, texts: &[String], space: Option<&str>) -> Result<Embedded, EmbedError> {
        if let Some(asked) = space.filter(|asked| *asked != self.space) {
            return Err(EmbedError::Refused(format!("it serves `{}`, not `{asked}`", self.space)));
        }
        let no_room = || EmbedError::Unavailable(format!("there is no memory for {} vectors", texts.len()));
        let len = texts.len().checked_mul(self.dimension).ok_or_else(no_room)?;
        let mut vectors: Vec<f32> = Vec::new();
        vectors.try_reserve_exact(len).map_err(|_| no_room())?;
        vectors.resize(len, f32::NAN);
        let mut message = [0u8; consts::ENGRAM_EMBED_MESSAGE_BYTES as usize];
        match self.host.ask(texts, &mut vectors, &mut message) {
            consts::ENGRAM_OK => Ok(Embedded {
                space: self.space.clone(),
                vectors: vectors.chunks_exact(self.dimension).map(<[f32]>::to_vec).collect(),
            }),
            consts::ENGRAM_EMBED_UNAVAILABLE => {
                Err(EmbedError::Unavailable(reason(&message, consts::ENGRAM_EMBED_UNAVAILABLE)))
            }
            refused => Err(EmbedError::Refused(reason(&message, refused))),
        }
    }

    fn dimension(&self) -> Option<usize> {
        Some(self.dimension)
    }

    fn space(&self) -> Option<String> {
        Some(self.space.clone())
    }

    // The room the host writes to, and each vector made of it.
    fn copies(&self) -> usize {
        2
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Writes as many coordinates and as many bytes of a reason as it is told.
    struct Writes(usize, usize, i32);

    impl Ask for Writes {
        fn ask(&self, _texts: &[String], vectors: &mut [f32], message: &mut [u8]) -> i32 {
            vectors[..self.0].fill(1.0);
            message[..self.1].fill(b'x');
            self.2
        }
    }

    fn asked(host: Writes) -> Result<Embedded, EmbedError> {
        let own = of_host(host, "s@1", 2).expect("a dimension a vector may have");
        own.embed(&["a".to_string(), "b".to_string()], None)
    }

    #[test]
    fn a_vector_the_host_did_not_write_is_not_a_number() {
        let whole = asked(Writes(4, 0, 0)).expect("it answered");
        assert_eq!(whole.vectors, [[1.0, 1.0], [1.0, 1.0]]);
        let short = asked(Writes(3, 0, 0)).expect("it said it answered");
        assert!(short.vectors[1][1].is_nan(), "a coordinate the host never wrote was made up: {short:?}");
    }

    #[test]
    fn a_reason_ends_at_its_nul_or_where_its_room_does() {
        let room = consts::ENGRAM_EMBED_MESSAGE_BYTES as usize;
        assert_eq!(
            asked(Writes(0, 3, consts::ENGRAM_EMBED_UNAVAILABLE)),
            Err(EmbedError::Unavailable("xxx".into()))
        );
        assert_eq!(asked(Writes(0, room, consts::ENGRAM_EMBED_REFUSED)), Err(EmbedError::Refused("x".repeat(room))));
        assert_eq!(asked(Writes(0, 0, 77)), Err(EmbedError::Refused("it answered 77 and gave no reason".into())));
    }
}
