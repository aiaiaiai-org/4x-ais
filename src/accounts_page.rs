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
    fn text(self, language: Language) -> &'static str {
        let (en, uk, ru) = match self {
            Self::NotConnected => (
                "Threads did not confirm the profile. Nothing was connected.",
                "Threads не підтвердив профіль. Нічого не підключено.",
                "Threads не подтвердил профиль. Ничего не подключено.",
            ),
            Self::SomeoneElses => (
                "This profile is connected to another account. Disconnect it there first.",
                "Цей профіль підключено до іншого акаунта. Спершу відключіть його там.",
                "Этот профиль подключён к другому аккаунту. Сначала отключите его там.",
            ),
            Self::MainTaken => (
                "You already have a main profile. Connect this one as managed.",
                "Головний профіль у вас уже є. Підключіть цей як керований.",
                "Главный профиль у вас уже есть. Подключите этот как управляемый.",
            ),
            Self::NoSuchProfile => (
                "This profile is no longer connected.",
                "Цей профіль уже не підключено.",
                "Этот профиль уже не подключён.",
            ),
            Self::Unavailable => (
                "Nothing was changed. Try again shortly.",
                "Нічого не змінено. Спробуйте трохи згодом.",
                "Ничего не изменено. Попробуйте чуть позже.",
            ),
        };
        language.pick(en, uk, ru)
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
    let heading = language.pick(
        "Connected profiles",
        "Підключені профілі",
        "Подключённые профили",
    );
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
    let why = language.pick(
        "Sign in to see your profiles.",
        "Увійдіть, щоб побачити свої профілі.",
        "Войдите, чтобы увидеть свои профили.",
    );
    let password = language.pick("Password", "Пароль", "Пароль");
    let submit = language.pick("Sign in", "Увійти", "Войти");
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

fn confirmation(view: &Overview<'_>, profile: &VerifiedProfile, proof: &str) -> String {
    let t = |en: &'static str, uk: &'static str, ru: &'static str| view.language.pick(en, uk, ru);
    let has_main = view
        .profiles
        .iter()
        .any(|held| held.level == ProfileLevel::Main && held.account_id != profile.account_id);
    let question = format!(
        "{} {} @{} {} {}?",
        t("Connect", "Підключити", "Подключить"),
        profile.provider.name(),
        profile.username,
        t("to", "до", "к"),
        view.pub_dress
    );
    let managed = t(
        "Connect as managed",
        "Підключити як керований",
        "Подключить как управляемый",
    );
    let main = t(
        "Connect as my main profile",
        "Підключити як головний",
        "Подключить как главный",
    );
    let cancel = t("Cancel", "Скасувати", "Отменить");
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

fn profile_card(view: &Overview<'_>, profile: &ConnectedProfile) -> String {
    let t = |en: &'static str, uk: &'static str, ru: &'static str| view.language.pick(en, uk, ru);
    let level = match profile.level {
        ProfileLevel::Main => t("main", "головний", "главный"),
        ProfileLevel::Managed => t("managed", "керований", "управляемый"),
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
        let label = if allowed {
            t(
                "Stop {name} from publishing",
                "Заборонити {name} публікувати",
                "Запретить {name} публиковать",
            )
        } else {
            t(
                "Let {name} publish",
                "Дозволити {name} публікувати",
                "Разрешить {name} публиковать",
            )
        }
        .replace("{name}", name);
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
        t("Disconnect", "Відключити", "Отключить"),
    );
    card + "</section>"
}

pub(crate) fn overview(view: &Overview<'_>, status: StatusCode) -> Response {
    let t = |en: &'static str, uk: &'static str, ru: &'static str| view.language.pick(en, uk, ru);
    let mut content = format!(
        "<p class=\"identity-status\">{}</p>",
        escape(view.pub_dress)
    );
    if let Some(notice) = view.notice {
        content += &alert(notice.text(view.language));
    }
    if let Some((profile, proof)) = view.pending {
        content += &confirmation(view, profile, proof);
    }
    for profile in view.profiles {
        content += &profile_card(view, profile);
    }
    if view.profiles.is_empty() && view.pending.is_none() {
        content += &format!(
            "<p class=\"identity-status\">{}</p>",
            t(
                "Nothing is connected yet.",
                "Ще нічого не підключено.",
                "Пока ничего не подключено.",
            )
        );
    }
    if view.can_connect && view.pending.is_none() {
        content += &format!(
            "<p><a class=\"text-action\" href=\"/accounts/threads/start\">{}</a></p>",
            t(
                "Connect Threads",
                "Підключити Threads",
                "Подключить Threads"
            )
        );
    }
    content += &action(view.csrf, "sign-out", &[], t("Sign out", "Вийти", "Выйти"));
    shell(view.language, status, &content)
}
