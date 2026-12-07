use crate::collapse::CollapseMode;
use crate::oracle::{AgyOracle, AgyPatchOracle, AnyOracle, CmdOracle, PatchCmdOracle};
use crate::tension::{InvariantSpec, TensionIsolation};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use std::time::Duration;

pub const CONFIG_FILE_NAME: &str = "rusteron.toml";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OracleConfig {
    #[serde(default = "default_oracle_kind")]
    pub kind: String,
    /// "direct" (mutates W' directly) | "patch" (zero-disk-access oracle emitting JSON Patch)
    #[serde(default = "default_oracle_mode")]
    pub mode: String,
    #[serde(default = "default_agy_args")]
    pub args: Vec<String>,
    #[serde(default)]
    pub command: String,
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,
}

impl Default for OracleConfig {
    fn default() -> Self {
        Self {
            kind: default_oracle_kind(),
            mode: default_oracle_mode(),
            args: default_agy_args(),
            command: String::new(),
            timeout_secs: default_timeout_secs(),
        }
    }
}

fn default_oracle_kind() -> String {
    "agy".to_string()
}

fn default_oracle_mode() -> String {
    "direct".to_string()
}

pub fn default_agy_args() -> Vec<String> {
    vec![
        "--mode".to_string(),
        "accept-edits".to_string(),
        "--disable-slash-commands".to_string(),
    ]
}

fn default_timeout_secs() -> u64 {
    120
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FieldConfig {
    #[serde(default = "default_max_steps")]
    pub max_steps: usize,
    #[serde(default = "default_parallel")]
    pub parallel: usize,
    #[serde(default = "default_collapse")]
    pub collapse: CollapseMode,
    #[serde(default)]
    pub tunneling: bool,
}

impl Default for FieldConfig {
    fn default() -> Self {
        Self {
            max_steps: default_max_steps(),
            parallel: default_parallel(),
            collapse: default_collapse(),
            tunneling: false,
        }
    }
}

fn default_max_steps() -> usize {
    5
}

fn default_parallel() -> usize {
    1
}

fn default_collapse() -> CollapseMode {
    CollapseMode::Ask
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntentSpec {
    pub id: String,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RusteronConfig {
    #[serde(default)]
    pub oracle: OracleConfig,
    #[serde(default)]
    pub field: FieldConfig,
    #[serde(default)]
    pub tension: TensionIsolation,
    #[serde(default)]
    pub invariant: Vec<InvariantSpec>,
    #[serde(default)]
    pub intent: Vec<IntentSpec>,
}

impl RusteronConfig {
    pub fn load(workspace: &Path) -> Result<Self> {
        let path = workspace.join(CONFIG_FILE_NAME);
        let raw = fs::read_to_string(&path)
            .with_context(|| format!("reading {}", path.display()))?;
        Self::parse(&raw)
    }

    pub fn parse(raw: &str) -> Result<Self> {
        let cfg: Self = toml::from_str(raw).context("parsing rusteron.toml")?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        if self.field.max_steps == 0 {
            bail!("field.max_steps must be >= 1");
        }
        if self.field.parallel == 0 || self.field.parallel > 4 {
            bail!("field.parallel must be in 1..=4");
        }
        let mut seen_names = std::collections::BTreeSet::new();
        for inv in &self.invariant {
            if inv.name.trim().is_empty() {
                bail!("invariant name must be non-empty");
            }
            if !seen_names.insert(inv.name.as_str()) {
                bail!("duplicate invariant name `{}` in rusteron.toml", inv.name);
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
        match self.oracle.mode.as_str() {
            "direct" | "patch" => {}
            other => bail!("unknown oracle.mode `{other}` (expected \"direct\" or \"patch\")"),
        }
        match self.oracle.kind.as_str() {
            "agy" => {}
            "cmd" => {
                if self.oracle.command.trim().is_empty() {
                    bail!("oracle.command must be non-empty when oracle.kind = \"cmd\"");
                }
            }
            other => bail!("unknown oracle.kind `{other}` (expected \"agy\" or \"cmd\")"),
        }
        Ok(())
    }

    pub fn build_oracle(&self, kind_override: Option<&str>) -> Result<AnyOracle> {
        let kind = kind_override.unwrap_or(self.oracle.kind.as_str());
        let timeout = Duration::from_secs(self.oracle.timeout_secs.max(1));
        match kind {
            "agy" => {
                if self.oracle.mode == "patch" {
                    Ok(AnyOracle::AgyPatch(AgyPatchOracle {
                        binary: "agy".to_string(),
                        args: self.oracle.args.clone(),
                        timeout,
                    }))
                } else {
                    Ok(AnyOracle::Agy(AgyOracle {
                        binary: "agy".to_string(),
                        args: self.oracle.args.clone(),
                        timeout,
                    }))
                }
            }
            "cmd" => {
                if self.oracle.command.trim().is_empty() {
                    bail!("oracle.command must be set in rusteron.toml to use --oracle cmd");
                }
                if self.oracle.mode == "patch" {
                    Ok(AnyOracle::PatchCmd(PatchCmdOracle {
                        command: self.oracle.command.clone(),
                        timeout,
                    }))
                } else {
                    Ok(AnyOracle::Cmd(CmdOracle {
                        command: self.oracle.command.clone(),
                        timeout,
                    }))
                }
            }
            other => bail!("unknown oracle `{other}` (expected \"agy\" or \"cmd\")"),
        }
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

    format!(
        r#"[oracle]
kind = "agy"
args = ["--mode", "accept-edits", "--disable-slash-commands"]
timeout_secs = 120

[field]
max_steps = 5
parallel = 1
collapse = "ask"

{invariants}"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;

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

        assert_eq!(cfg.oracle.kind, "agy");
        assert_eq!(
            cfg.oracle.args,
            vec!["--mode", "accept-edits", "--disable-slash-commands"]
        );
        assert_eq!(cfg.field.max_steps, 5);
        assert_eq!(cfg.field.parallel, 1);
        assert_eq!(cfg.field.collapse, CollapseMode::Ask);
        assert_eq!(cfg.invariant.len(), 1);
        assert_eq!(cfg.invariant[0].weight, 10);
    }

    #[test]
    fn test_rejects_invalid_parallel_or_unknown_oracle() {
        assert!(
            RusteronConfig::parse("[field]\nparallel = 0\n").is_err()
        );
        assert!(
            RusteronConfig::parse("[oracle]\nkind = \"bogus\"\n").is_err()
        );
        assert!(
            RusteronConfig::parse("[oracle]\nkind = \"cmd\"\ncommand = \"\"\n").is_err()
        );
    }
}
