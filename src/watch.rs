use anyhow::Result;
use notify::{Event, RecursiveMode, Watcher};
use std::path::Path;
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// Foreground debounced watcher: invokes `on_change` whenever workspace files change.
pub fn watch_workspace<F>(workspace: &Path, debounce: Duration, mut on_change: F) -> Result<()>
where
    F: FnMut() -> Result<()>,
{
    let (tx, rx) = mpsc::channel::<notify::Result<Event>>();
    let mut watcher = notify::recommended_watcher(move |res| {
        let _ = tx.send(res);
    })?;
    watcher.watch(workspace, RecursiveMode::Recursive)?;

    eprintln!("rusteron watch: observing {} (Ctrl+C to stop)", workspace.display());
    let mut last_run = Instant::now() - debounce;

    for res in rx {
        if let Ok(event) = res {
            // Ignore .git/ internal writes
            let relevant = event.paths.iter().any(|p| {
                !p.components().any(|c| c.as_os_str() == ".git")
            });
            if relevant && last_run.elapsed() >= debounce {
                last_run = Instant::now();
                if let Err(e) = on_change() {
                    eprintln!("rusteron watch error: {e:#}");
                }
            }
        }
    }

    Ok(())
}
