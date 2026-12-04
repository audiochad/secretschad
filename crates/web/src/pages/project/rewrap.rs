use leptos::prelude::*;
use secrets_client::{Error, REWRAP_CHUNK_BYTES, Workspace};

use super::{Loaded, Page};
use crate::login::Login;
use crate::ui::Act;

/// How many times a re-wrap plans again after the server refused a request because the project changed.
const RETRIES: u32 = 2;

/// Wraps sent, and wraps that the plan left `x25519`.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Outcome {
    sent: usize,
    left: usize,
}

fn wraps(n: usize) -> String {
    if n == 1 { "1 key wrap".into() } else { format!("{n} key wraps") }
}

fn notice(n: usize) -> String {
    let verb = if n == 1 { "needs" } else { "need" };
    format!(
        "{} of earlier keys of this project {verb} post-quantum protection: a future quantum computer could open a stored copy. Add it now. The keys and the secrets stay the same.",
        wraps(n)
    )
}

fn told(o: Outcome) -> String {
    let text = match o.sent {
        0 => "No key wrap changed.".to_owned(),
        1 => "1 key wrap now uses X-Wing.".to_owned(),
        n => format!("{n} key wraps now use X-Wing."),
    };
    if o.left == 0 {
        return text;
    }
    let verb = if o.left == 1 { "stays" } else { "stay" };
    format!(
        "{text} {} {verb} X25519: the person or machine has no X-Wing key yet, or you do not hold that key. A current client adds the X-Wing key when they use it. Then do this again.",
        wraps(o.left)
    )
}

/// The steps of `secrets-chad rewrap`: plan with every check of the client, send in chunks. After a refusal because
/// the project changed (`409`, `412`), it opens the project again and plans again: the server lists only the wraps
/// that are still `x25519`.
async fn run(login: &mut Login, d: &Loaded, progress: RwSignal<Option<(usize, usize)>>) -> Result<Outcome, Error> {
    let id = d.ws.project.state.project();
    let mut fresh: Option<Workspace> = None;
    let mut sent = 0;
    let mut attempt = 0;
    loop {
        let ws = fresh.as_ref().unwrap_or(&d.ws);
        let plan = login.api.plan_rewrap(ws, &login.identity).await?;
        let total = sent + plan.request.wraps.len();
        progress.set(Some((sent, total)));
        let step = |n: usize| {
            sent += n;
            progress.set(Some((sent, total)));
        };
        match login.api.rewrap_reporting(&ws.project, &plan.request, REWRAP_CHUNK_BYTES, step).await {
            Ok(()) => return Ok(Outcome { sent, left: plan.left }),
            Err(Error::Status { status: 409 | 412, .. }) if attempt < RETRIES => {
                attempt += 1;
                fresh = Some(login.open(id).await?);
            }
            Err(e) => return Err(e),
        }
    }
}

/// For owners: the `x25519` wraps of the project that the server lists, and the action that seals them again with
/// `xwing`.
#[component]
pub fn Rewrap(page: Page) -> impl IntoView {
    let listed = move || page.with(|d| d.rewraps).unwrap_or(0);
    let shown = move || page.owner() && listed() > 0;
    let progress = RwSignal::new(None::<(usize, usize)>);
    let outcome = RwSignal::new(None::<Outcome>);
    let go = move || {
        outcome.set(None);
        page.change(
            async move |l: &mut Login, d: &Loaded| {
                let result = run(l, d, progress).await;
                progress.set(None);
                outcome.set(Some(result?));
                Ok(())
            },
            || (),
        );
    };
    let counted = move || progress.get().map(|(sent, total)| format!("Sealing key wraps again: {sent} of {total}."));
    view! {
        <Show when=shown>
            <div class="warn" id="rewrap">
                <p>{move || notice(listed())}</p>
                <p><Act class="small plain" id="rewrap-go" label="Add post-quantum protection" on=go /></p>
            </div>
        </Show>
        <p class="soft" role="status" id="rewrap-progress" hidden=move || progress.with(Option::is_none)>{counted}</p>
        {move || outcome.get().map(|o| view! { <p class="key" role="status" id="rewrapped">{told(o)}</p> })}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_result_says_what_changed_and_what_stays() {
        assert_eq!(told(Outcome { sent: 3, left: 0 }), "3 key wraps now use X-Wing.");
        assert_eq!(told(Outcome { sent: 1, left: 0 }), "1 key wrap now uses X-Wing.");
        let rest = told(Outcome { sent: 0, left: 1 });
        assert!(rest.starts_with("No key wrap changed. 1 key wrap stays X25519"), "{rest}");
        assert!(notice(1).starts_with("1 key wrap of earlier keys of this project needs "));
        assert!(notice(2).starts_with("2 key wraps of earlier keys of this project need "));
    }
}
