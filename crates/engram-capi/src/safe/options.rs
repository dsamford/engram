//! How a database is opened, said as keys and values.
//!
//! # Why keys and values
//!
//! The library's `Options` is a builder: a method per choice, and a table of
//! some eighty settings reached by name. A C function per choice would be a
//! second copy of that surface, to be kept in step for ever, and every new
//! setting would be a new symbol. So there is one function — set a key to a
//! value — and the keys are the library's own setting names, plus the few
//! choices that are not settings there: where the data lives, whether the
//! database authenticates, the default graph, what a fatal error does.
//!
//! # A misspelt key fails where it is set
//!
//! A key this crate does not name is handed to the library's settings
//! table, which refuses a name it does not have and says the closest one it
//! does. That happens at the SET, not at the open: nothing is opened, no
//! directory is locked, and the program learns of its typo at the line that
//! made it. What can only be checked across keys — a path with no storage
//! that takes one — is checked when the options are built, which is still
//! before anything is opened.

use engram::{Error, ErrorCode, OnFatal, Options, Security};

use super::handles::{self, Kind};
use super::{consts, embed};
use super::objects::{Latch, Object};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Storage {
    Memory,
    Durable,
    Paged,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SecurityMode {
    Off,
    Defaults,
    File,
    Toml,
}

/// The name the built-in embedder answers to: a service may be given it, and
/// the last given is kept.
const BUILTIN: &str = "builtin";

/// The keys this crate answers itself. Every other key is a setting of the
/// library's.
const OWN_KEYS: &[&str] = &[
    "storage",
    "path",
    "cache_bytes",
    "security",
    "security.file",
    "security.toml",
    "default_graph.realm",
    "default_graph.namespace",
    "on_fatal",
    "handoff_spin",
    "embed_provider",
    "embed_builtin",
    "embed_builtin_own",
    "embed_builtin_length",
];

/// Options, as they have been set so far.
#[derive(Debug, Clone)]
pub(crate) struct OptionsState {
    storage: Storage,
    path: Option<String>,
    cache_bytes: Option<usize>,
    security: SecurityMode,
    security_file: Option<String>,
    security_toml: Option<String>,
    realm: u32,
    namespace: u32,
    on_fatal: OnFatal,
    /// How many times a call looks for its reply before its thread parks;
    /// `None` leaves the library's default.
    handoff_spin: Option<u32>,
    /// The library's settings, in the order they were set. Applied in that
    /// order at the open, so a setting given twice keeps the last.
    settings: Vec<(String, String)>,
    /// The host's embedding functions, and the services it named.
    embedders: embed::Named,
    /// The folder of the built-in embedder's model, and whether it is the
    /// host's own.
    built_in: Option<(String, bool)>,
    built_in_length: Option<usize>,
}

fn bad_value(key: &str, value: &str, takes: &str) -> Error {
    Error::new(
        ErrorCode::BadOptionValue,
        format!("`{key}` cannot be `{value}`: it takes {takes}"),
    )
}

fn number<T: std::str::FromStr>(key: &str, value: &str, takes: &str) -> Result<T, Error> {
    value.trim().parse::<T>().map_err(|_| bad_value(key, value, takes))
}

impl OptionsState {
    fn new() -> OptionsState {
        OptionsState {
            storage: Storage::Memory,
            path: None,
            cache_bytes: None,
            security: SecurityMode::Off,
            security_file: None,
            security_toml: None,
            realm: 1,
            namespace: 1,
            on_fatal: OnFatal::Poison,
            handoff_spin: None,
            settings: Vec::new(),
            embedders: embed::Named::default(),
            built_in: None,
            built_in_length: None,
        }
    }

    /// Have `service` asked by its name, and nothing else by it.
    fn ask(&mut self, service: engram::embed::Provider) {
        if service.name() == BUILTIN {
            self.built_in = None;
        }
        self.embedders.ask(service);
    }

    /// Set `key` to `value`, or refuse — by name, here, before anything is
    /// opened.
    fn set(&mut self, key: &str, value: &str) -> Result<(), Error> {
        match key {
            "storage" => {
                self.storage = match value {
                    "memory" => Storage::Memory,
                    "durable" => Storage::Durable,
                    "paged" => Storage::Paged,
                    _ => return Err(bad_value(key, value, "`memory`, `durable` or `paged`")),
                };
            }
            "path" => {
                if value.is_empty() {
                    return Err(bad_value(key, value, "a directory"));
                }
                self.path = Some(value.to_string());
            }
            "cache_bytes" => {
                self.cache_bytes = Some(number(key, value, "a whole number of bytes")?);
            }
            "security" => {
                self.security = match value {
                    "off" => SecurityMode::Off,
                    "defaults" => SecurityMode::Defaults,
                    "file" => SecurityMode::File,
                    "toml" => SecurityMode::Toml,
                    _ => return Err(bad_value(key, value, "`off`, `defaults`, `file` or `toml`")),
                };
            }
            "security.file" => {
                if value.is_empty() {
                    return Err(bad_value(key, value, "the path of a configuration file"));
                }
                self.security_file = Some(value.to_string());
            }
            "security.toml" => self.security_toml = Some(value.to_string()),
            "default_graph.realm" => self.realm = number(key, value, "a realm: a whole number below 2^32")?,
            "default_graph.namespace" => {
                self.namespace = number(key, value, "a namespace: a whole number below 2^32")?;
            }
            "on_fatal" => {
                self.on_fatal = match value {
                    "poison" => OnFatal::Poison,
                    "abort" => OnFatal::Abort,
                    _ => return Err(bad_value(key, value, "`poison` or `abort`")),
                };
            }
            "handoff_spin" => {
                self.handoff_spin = Some(number(
                    key,
                    value,
                    "a whole number of looks before a waiting thread parks; 0 parks at once",
                )?);
            }
            "embed_provider" => self.ask(embed::service(value, consts::ENGRAM_EMBED_KEY_NONE, "")?),
            // Read and checked as a database is opened by these options, once
            // the length is known too.
            "embed_builtin" | "embed_builtin_own" => {
                self.embedders.set(BUILTIN, None);
                self.built_in = Some((value.to_string(), key == "embed_builtin_own"));
            }
            "embed_builtin_length" => {
                self.built_in_length = Some(number(key, value, "how many numbers a vector is cut to")?);
            }
            setting => {
                // The library's own table decides, on options made only to
                // ask it: a name it does not have and a value the setting
                // cannot hold are both refused there, in its words.
                if let Err(refused) = Options::in_memory().set(setting, value) {
                    if refused.code() == ErrorCode::UnknownOption {
                        return Err(Error::new(
                            ErrorCode::UnknownOption,
                            format!(
                                "{}. Besides the settings, the keys are: {}",
                                refused.message().trim_end_matches('.'),
                                OWN_KEYS.join(", ")
                            ),
                        ));
                    }
                    return Err(refused);
                }
                self.settings.push((setting.to_string(), value.to_string()));
            }
        }
        Ok(())
    }

    /// The library's options these are — or the reason they are not ones a
    /// database can be opened with.
    pub(crate) fn build(&self) -> Result<Options, Error> {
        let incoherent = |what: String| Error::new(ErrorCode::BadOptionValue, what);
        let mut options = match (self.storage, self.path.as_deref()) {
            (Storage::Memory, None) => {
                if self.cache_bytes.is_some() {
                    return Err(incoherent(
                        "`cache_bytes` is set and `storage` is `memory`: only `paged` storage has a block \
                         cache"
                            .to_string(),
                    ));
                }
                Options::in_memory()
            }
            (Storage::Memory, Some(path)) => {
                return Err(incoherent(format!(
                    "`path` is `{path}` and `storage` is `memory`: a database in memory has no directory. \
                     Set `storage` to `durable` or `paged`, or do not set `path`"
                )));
            }
            (Storage::Durable, Some(path)) => {
                if self.cache_bytes.is_some() {
                    return Err(incoherent(
                        "`cache_bytes` is set and `storage` is `durable`: a durable database is fully \
                         resident and has no block cache. Set `storage` to `paged`, or do not set \
                         `cache_bytes`"
                            .to_string(),
                    ));
                }
                Options::durable(path)
            }
            (Storage::Paged, Some(path)) => {
                let Some(cache_bytes) = self.cache_bytes else {
                    return Err(incoherent(
                        "`storage` is `paged` and `cache_bytes` is not set: a paged database reads through \
                         a block cache, and its size is the program's to choose"
                            .to_string(),
                    ));
                };
                Options::paged(path, cache_bytes)
            }
            (Storage::Durable | Storage::Paged, None) => {
                return Err(incoherent(
                    "`storage` names a directory-backed database and `path` is not set".to_string(),
                ));
            }
        };
        let security = self.security()?;
        options = options
            .security(security)
            .default_graph(self.realm, self.namespace)
            .on_fatal(self.on_fatal);
        if let Some(looks) = self.handoff_spin {
            options = options.handoff_spin(looks);
        }
        for (name, value) in &self.settings {
            options = options.set(name, value)?;
        }
        let options = self.embedders.over(options)?;
        match (&self.built_in, self.built_in_length) {
            (Some((dir, true)), length) => options.embed_builtin_own(dir, length),
            (Some((dir, false)), None) => options.embed_builtin(dir),
            (None, None) => Ok(options),
            (_, Some(_)) => Err(Error::new(
                ErrorCode::BadOptionValue,
                "`embed_builtin_length` cuts the vectors of a model named by `embed_builtin_own`, and none is",
            )),
        }
    }

    /// The security configuration these options name — or the reason they
    /// name none a database could be opened with. What a database's open
    /// reads of them, and all the offline tools read.
    fn security(&self) -> Result<Security, Error> {
        let incoherent = |what: String| Error::new(ErrorCode::BadOptionValue, what);
        let security = match self.security {
            SecurityMode::Off => Security::Off,
            SecurityMode::Defaults => Security::Defaults,
            SecurityMode::File => match &self.security_file {
                Some(file) => Security::File(file.into()),
                None => {
                    return Err(incoherent(
                        "`security` is `file` and `security.file` is not set".to_string(),
                    ));
                }
            },
            SecurityMode::Toml => match &self.security_toml {
                Some(text) => Security::Toml(text.clone()),
                None => {
                    return Err(incoherent(
                        "`security` is `toml` and `security.toml` is not set".to_string(),
                    ));
                }
            },
        };
        // A configuration that was given and would not be read is a
        // database opened less secure than its program believes.
        if self.security_file.is_some() && self.security != SecurityMode::File {
            return Err(incoherent(
                "`security.file` is set and `security` is not `file`: the file would not be read".to_string(),
            ));
        }
        if self.security_toml.is_some() && self.security != SecurityMode::Toml {
            return Err(incoherent(
                "`security.toml` is set and `security` is not `toml`: the text would not be read".to_string(),
            ));
        }
        Ok(security)
    }
}

/// New options: a database in memory, authenticating nobody, every setting
/// at its default.
pub(crate) fn new() -> Result<u64, Error> {
    handles::insert(Kind::Options, Object::Options(Latch::new(OptionsState::new())))
}

/// Set one key.
pub(crate) fn set(options: u64, key: &str, value: &str) -> Result<(), Error> {
    let entry = handles::get(options, &[Kind::Options])?;
    entry.object().options()?.with(|state| state.set(key, value))
}

/// Name an embedding service, its credential handed over as `key_kind` says.
pub(crate) fn add_embed_provider(options: u64, spec: &str, key_kind: i32, key: &str) -> Result<(), Error> {
    let service = embed::service(spec, key_kind, key)?;
    let entry = handles::get(options, &[Kind::Options])?;
    entry.object().options()?.with(|state| {
        state.ask(service);
        Ok(())
    })
}

/// Give `name` an embedding function of the host's, or take it away. The name
/// is held to what the library takes here, not at the open.
pub(crate) fn set_embedder(
    options: u64,
    name: &str,
    embedder: Option<std::sync::Arc<dyn engram::Embedder>>,
) -> Result<(), Error> {
    if let Some(e) = &embedder {
        Options::in_memory().embedder(name, std::sync::Arc::clone(e))?;
    }
    let entry = handles::get(options, &[Kind::Options])?;
    entry.object().options()?.with(|state| {
        state.embedders.set(name, embedder);
        Ok(())
    })
}

/// The library's options these are.
pub(crate) fn build(options: u64) -> Result<Options, Error> {
    let entry = handles::get(options, &[Kind::Options])?;
    entry.object().options()?.with(|state| state.build())
}

/// The security configuration the options name: their `security`,
/// `security.file` and `security.toml`, judged as an open judges them. No
/// other key is read.
pub(crate) fn security_of(options: u64) -> Result<Security, Error> {
    let entry = handles::get(options, &[Kind::Options])?;
    entry.object().options()?.with(|state| state.security())
}

/// Free the options.
pub(crate) fn free(options: u64) -> Result<(), Error> {
    let entry = handles::get_even_if_broken(options, &[Kind::Options])?;
    let state = entry.object().options()?.take()?;
    handles::remove(options, &[Kind::Options])?;
    drop(state);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_that_is_misspelt_is_refused_where_it_is_set() {
        let mut o = OptionsState::new();
        let e = o.set("grup_commit", "false").expect_err("no such setting");
        assert_eq!(e.code(), ErrorCode::UnknownOption);
        assert!(e.message().contains("group_commit"), "{}", e.message());
        assert!(e.message().contains("storage"), "the crate's own keys are listed: {}", e.message());
        assert!(o.settings.is_empty(), "a refused key is not kept");
    }

    #[test]
    fn a_value_a_key_cannot_hold_is_refused_and_says_what_it_takes() {
        let mut o = OptionsState::new();
        assert_eq!(o.set("storage", "disk").expect_err("no").code(), ErrorCode::BadOptionValue);
        assert_eq!(o.set("on_fatal", "explode").expect_err("no").code(), ErrorCode::BadOptionValue);
        assert_eq!(o.set("handoff_spin", "a while").expect_err("no").code(), ErrorCode::BadOptionValue);
        o.set("handoff_spin", "0").expect("the spin, off");
        o.build().expect("options with the spin off still build");
        assert_eq!(o.set("cache_bytes", "big").expect_err("no").code(), ErrorCode::BadOptionValue);
        assert_eq!(o.set("workers", "several").expect_err("no").code(), ErrorCode::BadOptionValue);
        assert_eq!(
            o.set("default_graph.realm", "-1").expect_err("no").code(),
            ErrorCode::BadOptionValue
        );
    }

    #[test]
    fn keys_that_do_not_fit_together_are_refused_before_anything_opens() {
        let mut o = OptionsState::new();
        o.set("path", "somewhere").expect("a path");
        let e = o.build().expect_err("memory has no directory");
        assert_eq!(e.code(), ErrorCode::BadOptionValue);
        assert!(e.message().contains("storage"), "{}", e.message());

        let mut o = OptionsState::new();
        o.set("storage", "paged").expect("paged");
        o.set("path", "somewhere").expect("a path");
        assert!(o.build().expect_err("no cache size").message().contains("cache_bytes"));

        let mut o = OptionsState::new();
        o.set("security.file", "engram.toml").expect("a file");
        assert!(
            o.build().expect_err("a file nobody reads").message().contains("would not be read"),
            "a configuration given and ignored is refused"
        );
    }

    #[test]
    fn a_setting_given_is_a_setting_the_options_carry() {
        let mut o = OptionsState::new();
        o.set("workers", "3").expect("workers");
        o.set("storage", "memory").expect("memory");
        let built = o.build().expect("coherent");
        let workers = built.effective().into_iter().find(|(n, _)| *n == "workers").map(|(_, v)| v);
        assert_eq!(workers.as_deref(), Some("3"));
    }

    /// The offline tools read the security configuration alone, judged as an
    /// open judges it: keys that would not open a database do not stop them,
    /// and a configuration given and not read does.
    #[test]
    fn the_tools_read_the_security_keys_alone_and_judge_them_as_an_open_does() {
        let mut o = OptionsState::new();
        o.set("storage", "paged").expect("paged");
        o.set("path", "somewhere").expect("a path");
        o.set("security", "toml").expect("toml");
        o.set("security.toml", "[auth]\nmode = \"off\"\n").expect("the text");
        assert!(o.build().is_err(), "paged storage with no cache size opens nothing");
        assert!(matches!(o.security(), Ok(Security::Toml(t)) if t.contains("[auth]")));

        let mut o = OptionsState::new();
        o.set("security.file", "engram.toml").expect("a file");
        let e = o.security().expect_err("a file nobody reads");
        assert_eq!(e.code(), ErrorCode::BadOptionValue);
        assert!(e.message().contains("would not be read"), "{}", e.message());

        let mut o = OptionsState::new();
        o.set("security", "file").expect("file");
        assert!(o.security().expect_err("no file named").message().contains("`security.file` is not set"));
        assert!(matches!(OptionsState::new().security(), Ok(Security::Off)));
    }
}
