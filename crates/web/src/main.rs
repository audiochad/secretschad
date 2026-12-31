mod brand;
mod browser;
mod ctx;
mod js;
mod login;
mod pages;
mod route;
mod ui;

use leptos::{ev, prelude::*};

use crate::ctx::Ctx;
use crate::pages::account::Account;
use crate::pages::device::Device;
use crate::pages::entry::{LogIn, Poster, Recover, Signup};
use crate::pages::project::Project;
use crate::pages::projects::Projects;
use crate::route::Screen;

fn main() {
    leptos::mount::mount_to_body(App);
}

#[component]
fn App() -> impl IntoView {
    let (_, path, search) = browser::location().unwrap_or_default();
    let ctx = Ctx::new(route::parse(&browser::hash()));
    provide_context(ctx);
    ctx.start();
    let menu = RwSignal::new(false);
    let _ = window_event_listener(ev::hashchange, move |_| {
        menu.set(false);
        ctx.message.set(String::new());
        ctx.route.set(route::parse(&browser::hash()));
    });
    let invite = browser::query(&search, "invite");
    let code = browser::query(&search, "user_code");
    let path = path.trim_end_matches('/');
    let (on_signup, on_device, on_recover) = (path == "/signup", path == "/device", path == "/recover");
    let on_home = !on_signup && !on_device;
    let inside = move || ctx.who.get().is_some();
    let outside = move || ctx.ready.get() && !inside();
    let screen = Memo::new(move |_| ctx.route.get().screen());
    let tab = Memo::new(move |_| ctx.route.get().tab());
    let brand = RwSignal::new(None::<brand::Brand>);
    leptos::task::spawn_local(async move {
        let (found, css) = brand::load().await;
        brand::apply(&found, css);
        brand.set(Some(found));
    });
    let logo = move || brand.get().and_then(|b| b.logo);
    view! {
        <header>
            <a class="brand" class:logo=move || logo().is_some() href="/">
                {move || logo().map(|src| view! { <img src=src alt="" /> })}
                <span id="wordmark">
                    {move || brand.get().map(|b| b.name)}
                    <Show when=move || brand.get().is_some_and(|b| b.dot)><b>"."</b></Show>
                </span>
            </a>
            <nav>
                <Show when=move || inside() && !on_signup>
                    <button
                        type="button"
                        id="menu"
                        aria-label="Menu"
                        aria-controls="links"
                        aria-expanded=move || menu.get().to_string()
                        on:click=move |_| menu.update(|open| *open = !*open)
                    ></button>
                    <div id="links" class:open=menu on:click=move |_| menu.set(false)>
                        <a href="/#/">"Projects"</a>
                        <a href="/#/account" id="account">{move || ctx.who.get().map(|w| w.label())}</a>
                    </div>
                </Show>
                <button id="theme" aria-label="Switch between light and dark"></button>
            </nav>
        </header>
        <main aria-busy=move || ctx.is_busy().to_string()>
            <p id="message" role="alert">{move || ctx.message.get()}</p>
            <For each=move || ctx.notices.get() key=|n| n.clone() let:n>
                <p class="warn notice">{n}</p>
            </For>
            <Show when=move || ctx.tapping.get().is_some()>
                <section class="card wide tap">
                    <h2>{move || ctx.tapping.get()}</h2>
                    <div class="actions">
                        <button type="button" id="tap" class="lime" on:click=move |_| ctx.answer(true)>"Use my passkey"</button>
                        <button type="button" class="plain" on:click=move |_| ctx.answer(false)>"Cancel"</button>
                    </div>
                </section>
            </Show>
            <div class=move || if inside() { "stack" } else { "split" }>
                <Show when=outside><Poster /></Show>
                {on_signup.then(|| view! { <Signup invite /> })}
                {on_recover.then(|| view! { <Show when=outside><Recover /></Show> })}
                <Show when=move || outside() && !on_signup && !on_recover><LogIn on_device /></Show>
                <Show when=move || inside() && on_device>
                    <Device code=code.clone() />
                </Show>
                <Show when=move || inside() && on_home>
                    {move || match screen.get() {
                        Screen::Projects => view! { <Projects /> }.into_any(),
                        Screen::Account => view! { <Account /> }.into_any(),
                        Screen::Project(id) => view! { <Project id tab /> }.into_any(),
                    }}
                </Show>
            </div>
        </main>
    }
}
