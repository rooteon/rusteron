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

    eprintln!(
        "rusteron watch: observing {} (Ctrl+C to stop)",
        workspace.display()
    );
    let mut last_run = Instant::now() - debounce;

    for event in rx.into_iter().flatten() {
        // Ignore .git/, .rusteron/, and target/ build artifacts to prevent feedback loops.
        let relevant = event.paths.iter().any(|p| {
            !p.components().any(|c| {
                let s = c.as_os_str();
                s == ".git" || s == ".rusteron" || s == "target"
            })
        });
        if relevant && last_run.elapsed() >= debounce {
            if let Err(e) = on_change() {
                eprintln!("rusteron watch error: {e:#}");
            }
            // Stamp after on_change finishes so slow collapses don't immediately re-trigger.
            last_run = Instant::now();
        }
    }

    Ok(())
}
