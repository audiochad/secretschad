use leptos::prelude::*;
use secrets_client::{Error, Rewrapped};

use super::{Loaded, Page};
use crate::login::Login;
use crate::ui::Act;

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

fn told(o: Rewrapped) -> String {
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

fn stopped(e: &Error) -> String {
    let why = crate::ctx::explain(e);
    let end = if why.ends_with('.') { "" } else { "." };
    format!(
        "The re-wrap stopped. {why}{end} The wraps that the server stored stay X-Wing. The notice shows how many are left."
    )
}

/// The steps of `secrets-chad rewrap`: plan with every check of the client, then send, and plan again after the
/// project changed.
async fn run(login: &mut Login, d: &Loaded, progress: RwSignal<Option<(usize, usize)>>) -> Result<Rewrapped, Error> {
    let plan = login.api.plan_rewrap(&d.ws, &login.identity).await?;
    let report = |sent: usize, total: usize| progress.set(Some((sent, total)));
    login.api.rewrap_retrying(&d.ws, &login.identity, &mut login.pins, plan, report).await
}

/// For owners: the `x25519` wraps of the project that the server lists, and the action that seals them again with
/// `xwing`.
#[component]
pub fn Rewrap(page: Page) -> impl IntoView {
    let listed = move || page.with(|d| d.rewraps).unwrap_or(0);
    let shown = move || page.owner() && listed() > 0;
    let progress = RwSignal::new(None::<(usize, usize)>);
    let outcome = RwSignal::new(None::<Rewrapped>);
    let failed = RwSignal::new(String::new());
    let go = move || {
        outcome.set(None);
        failed.set(String::new());
        // A failure keeps the wraps of the requests that the server stored. The page loads again, so the notice
        // counts what is left.
        page.change(
            async move |l: &mut Login, d: &Loaded| {
                match run(l, d, progress).await {
                    Ok(done) => outcome.set(Some(done)),
                    Err(Error::LoggedOut) => return Err(Error::LoggedOut),
                    Err(e) => failed.set(stopped(&e)),
                }
                progress.set(None);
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
        <Show when=move || !failed.with(String::is_empty)>
            <p class="warn" role="alert" id="rewrap-failed">{move || failed.get()}</p>
        </Show>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_result_says_what_changed_and_what_stays() {
        assert_eq!(told(Rewrapped { sent: 3, left: 0 }), "3 key wraps now use X-Wing.");
        assert_eq!(told(Rewrapped { sent: 1, left: 0 }), "1 key wrap now uses X-Wing.");
        let rest = told(Rewrapped { sent: 0, left: 1 });
        assert!(rest.starts_with("No key wrap changed. 1 key wrap stays X25519"), "{rest}");
        assert_eq!(
            stopped(&Error::Network),
            "The re-wrap stopped. Cannot reach the server. The wraps that the server stored stay X-Wing. The notice shows how many are left."
        );
        assert!(notice(1).starts_with("1 key wrap of earlier keys of this project needs "));
        assert!(notice(2).starts_with("2 key wraps of earlier keys of this project need "));
    }
}
