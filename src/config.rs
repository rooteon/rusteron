use crate::collapse::CollapseMode;
use crate::sys::read_regular_file_strict;
use crate::tension::{InvariantSpec, TensionIsolation};
use crate::world::{find_root_config_entries, normalize_protect_pattern};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

pub use crate::world::CONFIG_FILE_NAME;

fn default_timeout_secs() -> u64 {
    120
}

fn default_collapse() -> CollapseMode {
    CollapseMode::Ask
}

fn deserialize_protect<'de, D>(deserializer: D) -> std::result::Result<Vec<PathBuf>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = Vec::<String>::deserialize(deserializer)?;
    raw.into_iter()
        .map(|s| normalize_protect_pattern(&s).map_err(serde::de::Error::custom))
        .collect()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TensionConfig {
    #[serde(default)]
    pub offline: bool,
    #[serde(default)]
    pub sandbox: bool,
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,
}

impl Default for TensionConfig {
    fn default() -> Self {
        Self {
            offline: false,
            sandbox: false,
            timeout_secs: default_timeout_secs(),
        }
    }
}

impl TensionConfig {
    pub fn isolation(&self) -> TensionIsolation {
        TensionIsolation {
            offline: self.offline,
            sandbox: self.sandbox,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FieldConfig {
    #[serde(default = "default_collapse")]
    pub collapse: CollapseMode,
    #[serde(default, deserialize_with = "deserialize_protect")]
    pub protect: Vec<PathBuf>,
}

impl Default for FieldConfig {
    fn default() -> Self {
        Self {
            collapse: default_collapse(),
            protect: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RusteronConfig {
    #[serde(default)]
    pub tension: TensionConfig,
    #[serde(default)]
    pub field: FieldConfig,
    #[serde(default)]
    pub invariant: Vec<InvariantSpec>,
}

impl RusteronConfig {
    pub fn load(workspace: &Path) -> Result<Self> {
        let entries = find_root_config_entries(workspace)?;
        if entries.len() > 1 {
            bail!(
                "ambiguous config files in {}: {:?}",
                workspace.display(),
                entries
            );
        }
        if let Some(only) = entries.first()
            && only != CONFIG_FILE_NAME
        {
            bail!(
                "non-canonical config filename `{}` (expected `{CONFIG_FILE_NAME}`)",
                only.to_string_lossy()
            );
        }

        let path = workspace.join(CONFIG_FILE_NAME);
        let (_meta, bytes) = read_regular_file_strict(&path)?;
        let raw = String::from_utf8(bytes)
            .with_context(|| format!("{} must be valid UTF-8", path.display()))?;
        Self::parse(&raw)
    }

    pub fn parse(raw: &str) -> Result<Self> {
        let cfg: Self = toml::from_str(raw).context("parsing rusteron.toml")?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        if self.tension.timeout_secs == 0 {
            bail!("tension.timeout_secs must be >= 1");
        }
        for pat in &self.field.protect {
            let raw = pat.to_str().ok_or_else(|| {
                anyhow::anyhow!("non-UTF-8 path in field.protect: {}", pat.display())
            })?;
            let normalized = normalize_protect_pattern(raw)?;
            if normalized.as_os_str() != pat.as_os_str() {
                bail!(
                    "unnormalized pattern `{}` in field.protect (expected `{}`)",
                    pat.display(),
                    normalized.display()
                );
            }
        }
        let mut seen_names = BTreeSet::new();
        for inv in &self.invariant {
            if inv.name.trim().is_empty() {
                bail!("invariant name must be non-empty");
            }
            if !seen_names.insert(inv.name.as_str()) {
                bail!("duplicate invariant name `{}` in rusteron.toml", inv.name);
            }
            if inv.run.trim().is_empty() {
                bail!("invariant `{}` command must be non-empty", inv.name);
            }
            if inv.weight == 0 {
                bail!("invariant `{}` weight must be >= 1", inv.name);
            }
            if inv.kind != "command" {
                bail!(
                    "unsupported invariant kind `{}` (expected \"command\")",
                    inv.kind
                );
            }
        }
        Ok(())
    }
}

pub fn generate_starter_config(workspace: &Path) -> String {
    let invariants = if workspace.join("Cargo.toml").exists() {
        r#"[[invariant]]
name = "cargo-check"
kind = "command"
run = "cargo check --quiet"
weight = 10

[[invariant]]
name = "cargo-test"
kind = "command"
run = "cargo test --quiet"
weight = 10
"#
    } else if workspace.join("package.json").exists() {
        r#"[[invariant]]
name = "npm-test"
kind = "command"
run = "npm test"
weight = 10
"#
    } else if workspace.join("pyproject.toml").exists() {
        r#"[[invariant]]
name = "pytest"
kind = "command"
run = "pytest -q"
weight = 10
"#
    } else {
        r#"[[invariant]]
name = "example-check"
kind = "command"
run = "true"
weight = 10
"#
    };

    let tension_block = if cfg!(target_os = "linux") {
        "[tension]\noffline = true\nsandbox = true\ntimeout_secs = 120\n\n"
    } else {
        "[tension]\ntimeout_secs = 120\n\n"
    };

    format!("{tension_block}[field]\ncollapse = \"ask\"\n\n{invariants}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_parses_valid_rusteron_toml_and_defaults() {
        let cfg = RusteronConfig::parse(
            r#"
[[invariant]]
name = "check"
run = "true"
"#,
        )
        .unwrap();

        assert_eq!(cfg.tension.timeout_secs, 120);
        assert!(!cfg.tension.offline);
        assert!(!cfg.tension.sandbox);
        assert_eq!(cfg.field.collapse, CollapseMode::Ask);
        assert_eq!(cfg.invariant.len(), 1);
        assert_eq!(cfg.invariant[0].weight, 10);
    }

    #[test]
    fn test_rejects_unknown_fields_and_invalid_values() {
        assert!(RusteronConfig::parse("[tension]\nofline = true\n").is_err());
        assert!(RusteronConfig::parse("[tension]\ntimeout_secs = 0\n").is_err());
        assert!(RusteronConfig::parse("[oracle]\nkind = \"cmd\"\n").is_err());
        assert!(
            RusteronConfig::parse("[[invariant]]\nname = \"a\"\nrun = \"   \"\n").is_err()
        );
        assert!(
            RusteronConfig::parse("[[invariant]]\nname = \"a\"\nrun = \"true\"\nweight = 0\n")
                .is_err()
        );
    }

    #[test]
    fn test_field_protect_normalizes_and_rejects_invalid_patterns() {
        let cfg = RusteronConfig::parse(
            r#"
[field]
protect = ["tests/", "src/lib.rs"]
"#,
        )
        .unwrap();
        assert_eq!(
            cfg.field.protect,
            vec![PathBuf::from("tests"), PathBuf::from("src/lib.rs")]
        );
        assert!(FieldConfig::default().protect.is_empty());

        for bad in [
            "tests/**",
            "./tests/",
            "../x",
            "/abs",
            "",
            "tests//a",
            "tests/.",
            "tests\\a",
        ] {
            let toml = format!("[field]\nprotect = [{bad:?}]\n");
            assert!(
                RusteronConfig::parse(&toml).is_err(),
                "expected parse rejection for protect pattern `{bad}`"
            );
        }

        let mut manual = RusteronConfig::default();
        manual.field.protect = vec![PathBuf::from("tests/**")];
        assert!(manual.validate().is_err());
        manual.field.protect = vec![PathBuf::from("./tests/")];
        assert!(manual.validate().is_err());
        manual.field.protect = vec![PathBuf::from("tests/")];
        assert!(manual.validate().is_err());
        manual.field.protect = vec![PathBuf::from("")];
        assert!(manual.validate().is_err());
    }

    #[cfg(unix)]
    #[test]
    fn test_config_load_rejects_symlink_directory_fifo_and_mixed_case() {
        use std::fs;
        use std::os::unix::fs::symlink;
        use std::process::Command;

        let ok_dir = TempDir::new().unwrap();
        fs::write(ok_dir.path().join("rusteron.toml"), "[field]\n").unwrap();
        assert!(RusteronConfig::load(ok_dir.path()).is_ok());

        let mc_dir = TempDir::new().unwrap();
        fs::write(mc_dir.path().join("Rusteron.toml"), "[field]\n").unwrap();
        assert!(RusteronConfig::load(mc_dir.path()).is_err());

        let dup_dir = TempDir::new().unwrap();
        fs::write(dup_dir.path().join("rusteron.toml"), "[field]\n").unwrap();
        let _ = fs::write(dup_dir.path().join("Rusteron.toml"), "[field]\n");
        if dup_dir.path().join("Rusteron.toml").exists()
            && dup_dir.path().join("rusteron.toml").exists()
        {
            assert!(RusteronConfig::load(dup_dir.path()).is_err());
        }

        let sym_dir = TempDir::new().unwrap();
        fs::write(sym_dir.path().join("real.toml"), "[field]\n").unwrap();
        symlink(
            sym_dir.path().join("real.toml"),
            sym_dir.path().join("rusteron.toml"),
        )
        .unwrap();
        assert!(RusteronConfig::load(sym_dir.path()).is_err());

        let zero_dir = TempDir::new().unwrap();
        symlink("/dev/zero", zero_dir.path().join("rusteron.toml")).unwrap();
        assert!(RusteronConfig::load(zero_dir.path()).is_err());

        let dir_toml = TempDir::new().unwrap();
        fs::create_dir_all(dir_toml.path().join("rusteron.toml")).unwrap();
        assert!(RusteronConfig::load(dir_toml.path()).is_err());

        let fifo_dir = TempDir::new().unwrap();
        let st = Command::new("mkfifo")
            .arg(fifo_dir.path().join("rusteron.toml"))
            .status()
            .unwrap();
        assert!(st.success());
        assert!(RusteronConfig::load(fifo_dir.path()).is_err());

        let utf8_dir = TempDir::new().unwrap();
        fs::write(utf8_dir.path().join("rusteron.toml"), b"\xff\xfe").unwrap();
        assert!(RusteronConfig::load(utf8_dir.path()).is_err());
    }

    #[test]
    fn test_generate_starter_config_emits_linux_tension_isolation() {
        let dir = TempDir::new().unwrap();
        let raw = generate_starter_config(dir.path());
        let cfg = RusteronConfig::parse(&raw).unwrap();

        if cfg!(target_os = "linux") {
            assert!(raw.contains("[tension]\noffline = true\nsandbox = true"));
            assert!(cfg.tension.offline);
            assert!(cfg.tension.sandbox);
        } else {
            assert!(!cfg.tension.offline);
            assert!(!cfg.tension.sandbox);
        }
    }
}
