// © 2026 aiaiaiai · aiaiaiai.org
// SPDX-License-Identifier: Apache-2.0

//! The connected profiles page, rendered on the server like the sign-in page.

use axum::{http::StatusCode, response::Response};

use crate::{
    page::{Language, Message, Scripts, World, document, escape},
    store::{ConnectedProfile, ProfileLevel, VerifiedProfile},
};

#[derive(Clone, Copy, Debug)]
pub(crate) enum Notice {
    NotConnected,
    SomeoneElses,
    MainTaken,
    NoSuchProfile,
    Unavailable,
}

impl Notice {
    fn text(self, uk: bool) -> &'static str {
        let (en, ukr) = match self {
            Self::NotConnected => (
                "Threads did not confirm the profile. Nothing was connected.",
                "Threads не підтвердив профіль. Нічого не підключено.",
            ),
            Self::SomeoneElses => (
                "This profile is connected to another account. Disconnect it there first.",
                "Цей профіль підключено до іншого акаунта. Спершу відключіть його там.",
            ),
            Self::MainTaken => (
                "You already have a main profile. Connect this one as managed.",
                "Головний профіль у вас уже є. Підключіть цей як керований.",
            ),
            Self::NoSuchProfile => (
                "This profile is no longer connected.",
                "Цей профіль уже не підключено.",
            ),
            Self::Unavailable => (
                "Nothing was changed. Try again shortly.",
                "Нічого не змінено. Спробуйте трохи згодом.",
            ),
        };
        if uk { ukr } else { en }
    }
}

pub(crate) struct Overview<'a> {
    pub(crate) language: Language,
    pub(crate) pub_dress: &'a str,
    pub(crate) csrf: &'a str,
    pub(crate) profiles: &'a [ConnectedProfile],
    pub(crate) pending: Option<(&'a VerifiedProfile, &'a str)>,
    pub(crate) can_connect: bool,
    /// (client id, name) of the products that may be let publish.
    pub(crate) products: &'a [(&'a str, &'a str)],
    pub(crate) notice: Option<Notice>,
}

fn shell(language: Language, status: StatusCode, content: &str) -> Response {
    let heading = if language == Language::Ukrainian {
        "Підключені профілі"
    } else {
        "Connected profiles"
    };
    let body = format!("<p class=\"surface-kicker\">aiaiaiai AIS</p><h1>{heading}</h1>{content}");
    document(
        language,
        World::Ecosystem,
        status,
        heading,
        &body,
        "",
        Scripts::default(),
    )
}

fn alert(text: &str) -> String {
    format!("<p class=\"identity-error\" role=\"alert\">{text}</p>")
}

pub(crate) fn sign_in(
    language: Language,
    status: StatusCode,
    message: Option<Message>,
    address: &str,
    form: &str,
) -> Response {
    let uk = language == Language::Ukrainian;
    let (why, password, submit) = if uk {
        ("Увійдіть, щоб побачити свої профілі.", "Пароль", "Увійти")
    } else {
        ("Sign in to see your profiles.", "Password", "Sign in")
    };
    let notice = message
        .map(|message| alert(message.text(language)))
        .unwrap_or_default();
    let content = format!(
        "<p class=\"identity-status\">{why}</p>{notice}\
         <form class=\"identity-form ecosystem-auth-form\" method=\"post\" action=\"/accounts/session\">\
         <input type=\"hidden\" name=\"form\" value=\"{form}\">\
         <label for=\"pub_dress\">pub_dress</label>\
         <div class=\"address-field\"><input id=\"pub_dress\" name=\"pub_dress\" value=\"{address}\" \
         autocomplete=\"username\" autocapitalize=\"none\" spellcheck=\"false\" required></div>\
         <label for=\"password\">{password}</label>\
         <div class=\"password-field\"><input id=\"password\" name=\"password\" type=\"password\" \
         autocomplete=\"current-password\" required></div>\
         <button type=\"submit\">{submit}</button></form>",
        form = escape(form),
        address = escape(address),
    );
    shell(language, status, &content)
}

/// One button that posts one action.
fn action(csrf: &str, path: &str, fields: &[(&str, &str)], label: &str) -> String {
    let fields: String = fields
        .iter()
        .map(|(name, value)| {
            format!(
                "<input type=\"hidden\" name=\"{name}\" value=\"{}\">",
                escape(value)
            )
        })
        .collect();
    format!(
        "<form class=\"profile-action\" method=\"post\" action=\"/accounts/{path}\">\
         <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">{fields}\
         <button type=\"submit\">{label}</button></form>",
        csrf = escape(csrf),
        label = escape(label),
    )
}

fn confirmation(view: &Overview<'_>, profile: &VerifiedProfile, proof: &str, uk: bool) -> String {
    let has_main = view
        .profiles
        .iter()
        .any(|held| held.level == ProfileLevel::Main && held.account_id != profile.account_id);
    let question = if uk {
        format!(
            "Підключити {} @{} до {}?",
            profile.provider.name(),
            profile.username,
            view.pub_dress
        )
    } else {
        format!(
            "Connect {} @{} to {}?",
            profile.provider.name(),
            profile.username,
            view.pub_dress
        )
    };
    let managed = if uk {
        "Підключити як керований"
    } else {
        "Connect as managed"
    };
    let main = if uk {
        "Підключити як головний"
    } else {
        "Connect as my main profile"
    };
    let cancel = if uk { "Скасувати" } else { "Cancel" };
    let mut content = format!("<section class=\"profile\"><h2>{}</h2>", escape(&question));
    if !has_main {
        content += &action(
            view.csrf,
            "confirm",
            &[("level", "main"), ("proof", proof)],
            main,
        );
    }
    content += &action(
        view.csrf,
        "confirm",
        &[("level", "managed"), ("proof", proof)],
        managed,
    );
    content += &action(view.csrf, "cancel", &[], cancel);
    content + "</section>"
}

fn profile_card(view: &Overview<'_>, profile: &ConnectedProfile, uk: bool) -> String {
    let level = match (profile.level, uk) {
        (ProfileLevel::Main, true) => "головний",
        (ProfileLevel::Main, false) => "main",
        (ProfileLevel::Managed, true) => "керований",
        (ProfileLevel::Managed, false) => "managed",
    };
    let mut card = format!(
        "<section class=\"profile\"><h2>@{}</h2><p class=\"identity-status\">{} · {level}</p>",
        escape(&profile.username),
        profile.provider.name(),
    );
    // Registered products first, then any still permitted but no longer
    // registered, so it can always be stopped.
    let gone = profile
        .products
        .iter()
        .filter(|id| !view.products.iter().any(|(known, _)| known == id))
        .map(|id| (id.as_str(), id.as_str()));
    for (id, name) in view.products.iter().copied().chain(gone) {
        let allowed = profile.products.iter().any(|held| held == id);
        let label = match (allowed, uk) {
            (true, true) => format!("Заборонити {name} публікувати"),
            (true, false) => format!("Stop {name} from publishing"),
            (false, true) => format!("Дозволити {name} публікувати"),
            (false, false) => format!("Let {name} publish"),
        };
        card += &action(
            view.csrf,
            "permission",
            &[
                ("profile", &profile.id),
                ("product", id),
                ("allow", if allowed { "no" } else { "yes" }),
            ],
            &label,
        );
    }
    card += &action(
        view.csrf,
        "disconnect",
        &[("profile", &profile.id)],
        if uk {
            "Відключити"
        } else {
            "Disconnect"
        },
    );
    card + "</section>"
}

pub(crate) fn overview(view: &Overview<'_>, status: StatusCode) -> Response {
    let uk = view.language == Language::Ukrainian;
    let mut content = format!(
        "<p class=\"identity-status\">{}</p>",
        escape(view.pub_dress)
    );
    if let Some(notice) = view.notice {
        content += &alert(notice.text(uk));
    }
    if let Some((profile, proof)) = view.pending {
        content += &confirmation(view, profile, proof, uk);
    }
    for profile in view.profiles {
        content += &profile_card(view, profile, uk);
    }
    if view.profiles.is_empty() && view.pending.is_none() {
        content += if uk {
            "<p class=\"identity-status\">Ще нічого не підключено.</p>"
        } else {
            "<p class=\"identity-status\">Nothing is connected yet.</p>"
        };
    }
    if view.can_connect && view.pending.is_none() {
        content += &format!(
            "<p><a class=\"text-action\" href=\"/accounts/threads/start\">{}</a></p>",
            if uk {
                "Підключити Threads"
            } else {
                "Connect Threads"
            }
        );
    }
    content += &action(
        view.csrf,
        "sign-out",
        &[],
        if uk { "Вийти" } else { "Sign out" },
    );
    shell(view.language, status, &content)
}
