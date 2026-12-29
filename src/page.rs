// © 2026 aiaiaiai · aiaiaiai.org
// SPDX-License-Identifier: Apache-2.0

//! The sign-in page, rendered on the server. One flow, two skins; the markup
//! uses the class names of `packages/auth-view` so `static/auth.css` styles it.

use axum::{
    http::{
        HeaderMap, HeaderValue, StatusCode,
        header::{ACCEPT_LANGUAGE, CACHE_CONTROL, CONTENT_TYPE},
    },
    response::{IntoResponse, Response},
};

use crate::{config::Skin, store::DISCRIMINATORS};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Language {
    English,
    Ukrainian,
    Russian,
}

impl Language {
    /// The same sentence in this language.
    pub(crate) fn pick<'a>(self, en: &'a str, uk: &'a str, ru: &'a str) -> &'a str {
        match self {
            Self::English => en,
            Self::Ukrainian => uk,
            Self::Russian => ru,
        }
    }
}

impl From<&HeaderMap> for Language {
    fn from(headers: &HeaderMap) -> Self {
        let first = headers
            .get(ACCEPT_LANGUAGE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(',').next())
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        // The primary subtag alone names the language: `uk`, `uk-UA`, `uk;q=1`.
        match first.split(['-', '_', ';']).next().unwrap_or("") {
            "uk" => Self::Ukrainian,
            "ru" => Self::Russian,
            _ => Self::English,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Message {
    UnknownClient,
    Expired,
    Unavailable,
    InvalidAddress,
    InvalidCredentials,
    RateLimited,
    PasswordsDiffer,
    PasswordLength,
    PasswordWhitespace,
    Taken,
    NoFreePrefix,
    ChoosePrefix,
    SamePassword,
}

impl Message {
    pub fn text(self, language: Language) -> &'static str {
        let (en, uk, ru) = match self {
            Self::UnknownClient => (
                "This sign-in request did not come from a known product.",
                "Цей запит на вхід надійшов не від відомого продукту.",
                "Этот запрос на вход пришёл не от известного продукта.",
            ),
            Self::Expired => (
                "This sign-in has expired. Go back to the product and start again.",
                "Час на вхід минув. Поверніться до продукту й почніть знову.",
                "Время на вход истекло. Вернитесь в продукт и начните снова.",
            ),
            Self::Unavailable => (
                "Sign-in is unavailable right now. Try again shortly.",
                "Вхід зараз недоступний. Спробуйте трохи згодом.",
                "Вход сейчас недоступен. Попробуйте чуть позже.",
            ),
            Self::InvalidAddress => (
                "That name cannot be used. Use letters, digits and single hyphens.",
                "Це ім'я не підходить. Використовуйте літери, цифри й поодинокі дефіси.",
                "Это имя не подходит. Используйте буквы, цифры и одиночные дефисы.",
            ),
            Self::InvalidCredentials => (
                "The name or password is incorrect.",
                "Неправильне ім'я або пароль.",
                "Неверное имя или пароль.",
            ),
            Self::RateLimited => (
                "Too many attempts. Wait a little and try again.",
                "Забагато спроб. Зачекайте трохи й спробуйте знову.",
                "Слишком много попыток. Подождите немного и попробуйте снова.",
            ),
            Self::PasswordsDiffer => (
                "The passwords do not match.",
                "Паролі не збігаються.",
                "Пароли не совпадают.",
            ),
            Self::PasswordLength => (
                "Use a password of 8 to 128 characters.",
                "Пароль має містити від 8 до 128 символів.",
                "Пароль должен содержать от 8 до 128 символов.",
            ),
            Self::PasswordWhitespace => (
                "The password cannot start or end with a space or contain control characters.",
                "Пароль не може починатися чи закінчуватися пробілом або містити керівні символи.",
                "Пароль не может начинаться или заканчиваться пробелом или содержать управляющие символы.",
            ),
            Self::Taken => (
                "That name was just taken. Choose another one.",
                "Це ім'я щойно зайняли. Оберіть інше.",
                "Это имя только что заняли. Выберите другое.",
            ),
            Self::NoFreePrefix => (
                "That name is no longer available. Choose another one.",
                "Це ім'я вже недоступне. Оберіть інше.",
                "Это имя уже недоступно. Выберите другое.",
            ),
            Self::ChoosePrefix => (
                "More than one account uses this name. Choose yours.",
                "Цим ім'ям користується кілька акаунтів. Оберіть свій.",
                "Этим именем пользуются несколько аккаунтов. Выберите свой.",
            ),
            Self::SamePassword => (
                "Choose a new password, not the current one.",
                "Оберіть новий пароль, а не поточний.",
                "Выберите новый пароль, а не текущий.",
            ),
        };
        language.pick(en, uk, ru)
    }
}

pub enum Step<'a> {
    /// The person names who they are.
    Identify {
        prefix: char,
        slug: &'a str,
    },
    /// `slug` products only: the slug belongs to several addresses.
    ChoosePrefix {
        slug: &'a str,
        prefixes: &'a [char],
    },
    SignIn {
        pub_dress: &'a str,
        slug: &'a str,
    },
    /// `assignment` seals the address, so the person cannot swap in a prefix
    /// AIS did not assign.
    Register {
        pub_dress: &'a str,
        slug: &'a str,
        assignment: &'a str,
    },
}

/// Where the page is set. Presentation only: the flow, fields, CSP and the
/// token contract are identical in every world.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum World {
    /// The neutral aiaiaiai surface every product gets.
    Ecosystem,
    /// The 0x1 evening scene, for the 0x1 client and its legacy `nilx-one`.
    OneX,
}

impl World {
    pub fn of(client_id: &str) -> Self {
        match client_id {
            "0x1" | "nilx-one" => Self::OneX,
            _ => Self::Ecosystem,
        }
    }
}

pub struct View<'a> {
    pub language: Language,
    pub world: World,
    /// `host[:port]` of this issuer, shown as the page's own address.
    pub issuer_host: &'a str,
    pub skin: Skin,
    pub product: &'a str,
    pub signed: &'a str,
    pub redirect_origin: &'a str,
    pub message: Option<Message>,
    pub locked_address: bool,
    /// A Telegram chat login: the page runs inside Telegram and hands its
    /// signed `initData` to the client through the code exchange.
    pub telegram: bool,
    /// Where this same request continues through Telegram, when AIS can take
    /// it there. The page never offers a way in that would be refused.
    pub telegram_sign_in: Option<&'a str>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Holds {
    Address,
    Password,
}

/// One labelled input in its frame. `before` is markup ahead of the input,
/// `after` is markup behind it.
///
/// The 0x1 world keeps the label inside the frame: it rests where a
/// placeholder would and moves up once the field holds a value, so a filled
/// form still says what is what.
fn field(
    world: World,
    holds: Holds,
    id: &str,
    label: &str,
    before: &str,
    attributes: &str,
    after: &str,
) -> String {
    let (frame, icon) = match holds {
        Holds::Address => ("address-field", ICON_USER),
        Holds::Password => ("password-field", ICON_LOCK),
    };
    match world {
        World::Ecosystem => format!(
            "<label for=\"{id}\">{label}</label>\
             <div class=\"{frame}\">{before}<input id=\"{id}\" {attributes}>{after}</div>"
        ),
        World::OneX => format!(
            "<div class=\"{frame}\">{icon}{before}<span class=\"world-input\">\
             <input id=\"{id}\" {attributes} placeholder=\" \"><label for=\"{id}\">{label}</label></span>{after}</div>"
        ),
    }
}

/// The look at a typed password. Hidden until the page's own script takes it
/// over, so nobody meets a button that does nothing.
fn password_eye(view: &View<'_>) -> String {
    if view.world != World::OneX {
        return String::new();
    }
    format!(
        "<button type=\"button\" class=\"world-eye\" data-password-eye aria-pressed=\"false\" aria-label=\"{}\" hidden>{ICON_EYE}</button>",
        view.language
            .pick("Show the password", "Показати пароль", "Показать пароль")
    )
}

/// The line that names AIS and the product. It reads the same in every world;
/// in 0x1 the product is a badge at the far end.
fn kicker(world: World, product: Option<&str>) -> String {
    let product = product.map(|product| {
        format!(
            "<span class=\"auth-product-name\">{}</span>",
            escape(product)
        )
    });
    match (world, product) {
        (World::Ecosystem, None) => "<p class=\"surface-kicker\">aiaiaiai AIS</p>".to_owned(),
        (World::Ecosystem, Some(product)) => {
            format!("<p class=\"surface-kicker\">aiaiaiai AIS × {product}</p>")
        }
        (World::OneX, product) => format!(
            "<p class=\"surface-kicker\">{ICON_MARK}<span class=\"world-wordmark\">aiaiaiai AIS</span>{}</p>",
            product
                .map(|product| format!("<span class=\"visually-hidden\"> × </span>{product}"))
                .unwrap_or_default()
        ),
    }
}

/// The heading of a 0x1 page, with the name of the world in gold.
fn world_heading(heading: &str) -> String {
    heading.replace("0x1", "<span class=\"world-accent\">0x1</span>")
}

pub fn render(view: &View<'_>, status: StatusCode, step: Step<'_>) -> Response {
    let t = |en: &'static str, uk: &'static str, ru: &'static str| view.language.pick(en, uk, ru);
    let notice = view
        .message
        .map(|message| {
            format!(
                "<p class=\"identity-error\" role=\"alert\">{}</p>",
                message.text(view.language)
            )
        })
        .unwrap_or_default();
    let request = format!(
        "<input type=\"hidden\" name=\"request\" value=\"{}\">{}",
        escape(view.signed),
        if view.telegram {
            "<input type=\"hidden\" name=\"telegram_init_data\" value=\"\">"
        } else {
            ""
        }
    );
    let one = view.world == World::OneX;
    let sign_in_heading = if one {
        t("Sign in to 0x1", "Увійти в 0x1", "Вход в 0x1")
    } else {
        t("Sign in", "Вхід", "Вход")
    };
    let enter_icon = if one { ICON_ENTER } else { "" };
    let eye = password_eye(view);
    let password = t("Password", "Пароль", "Пароль");
    let sign_in = t("Sign in", "Увійти", "Войти");
    let next = t("Continue", "Далі", "Далее");
    let name_label = match view.skin {
        Skin::Cell => "pub_dress",
        Skin::Slug => t("Name", "Ім'я", "Имя"),
    };
    let cell_entry = matches!(&step, Step::Identify { .. }) && view.skin == Skin::Cell;
    let credential_autofill = cell_entry || matches!(&step, Step::SignIn { .. });
    // The other way in stands next to the password, never next to a new one.
    let telegram_sign_in = view
        .telegram_sign_in
        .filter(|_| matches!(&step, Step::Identify { .. } | Step::SignIn { .. }))
        .map(|href| {
            format!(
                "<a class=\"world-secondary\" href=\"{}\">{ICON_TELEGRAM}<span class=\"visually-hidden\">{} </span>Telegram</a>",
                escape(href),
                t("Sign in with", "Увійти через", "Войти через"),
            )
        })
        .unwrap_or_default();
    // Reaching the password form confirms address resolution only.
    let reaction = if !one {
        ""
    } else if !status.is_success() {
        r#" data-avaia-mood="sad""#
    } else if matches!(&step, Step::SignIn { .. } | Step::Register { .. }) {
        r#" data-avaia-mood="happy""#
    } else {
        r#" data-avaia-mood="neutral""#
    };
    let (heading, form) = match step {
        Step::Identify { prefix, slug } => {
            let address = match view.skin {
                Skin::Cell => field(
                    view.world,
                    Holds::Address,
                    "slug",
                    name_label,
                    &format!(
                        "<span class=\"digit-selector\">{}</span>",
                        prefix_select(prefix, &DISCRIMINATORS, view.language)
                    ),
                    &format!(
                        "name=\"slug\" value=\"{}\" autocomplete=\"username\" autocapitalize=\"none\" \
                         spellcheck=\"false\" required",
                        escape(slug)
                    ),
                    "",
                ),
                Skin::Slug => field(
                    view.world,
                    Holds::Address,
                    "slug",
                    name_label,
                    "",
                    &format!(
                        "name=\"slug\" value=\"{}\" autocomplete=\"off\" \
                         autocapitalize=\"none\" spellcheck=\"false\" required autofocus",
                        escape(slug)
                    ),
                    "",
                ),
            };
            let saved_password = if cell_entry {
                format!(
                    "<fieldset hidden disabled data-saved-login>{field}{newcomer}</fieldset>",
                    field = field(
                        view.world,
                        Holds::Password,
                        "password",
                        password,
                        "",
                        "name=\"password\" type=\"password\" autocomplete=\"current-password\"",
                        &eye,
                    ),
                    // With both fields in sight, a new person needs to know
                    // that the password is not theirs to fill yet.
                    newcomer = if one {
                        format!(
                            "<p class=\"password-note\">{}</p>",
                            t(
                                "New here? Enter a new name without a password.",
                                "Вперше тут? Введіть нове ім'я без пароля.",
                                "Впервые? Введите новое имя без пароля.",
                            )
                        )
                    } else {
                        String::new()
                    },
                )
            } else {
                String::new()
            };
            // The label once both fields are in sight; without the script the
            // first step only moves on.
            let entry_label = if one && cell_entry {
                format!(" data-entry-label=\"{sign_in}\"")
            } else {
                String::new()
            };
            (
                sign_in_heading,
                format!(
                    "<input type=\"hidden\" name=\"step\" value=\"identify\">{address}{saved_password}\
                     <button type=\"submit\" data-login-label=\"{sign_in}\"{entry_label}>{enter_icon}{next}</button>",
                ),
            )
        }
        Step::ChoosePrefix { slug, prefixes } => (
            sign_in_heading,
            format!(
                "<input type=\"hidden\" name=\"step\" value=\"choose\"><input type=\"hidden\" name=\"slug\" value=\"{slug}\">\
                 {address}<button type=\"submit\">{enter_icon}{next}</button>",
                slug = escape(slug),
                address = field(
                    view.world,
                    Holds::Address,
                    "slug-view",
                    name_label,
                    &format!(
                        "<span class=\"digit-selector\">{}</span>",
                        prefix_select(prefixes[0], prefixes, view.language)
                    ),
                    &format!("value=\"{}\" readonly", escape(slug)),
                    "",
                ),
            ),
        ),
        Step::SignIn { pub_dress, slug } => (
            sign_in_heading,
            format!(
                "<input type=\"hidden\" name=\"step\" value=\"sign_in\">{username}{password}\
                 <button type=\"submit\">{enter_icon}{sign_in}</button>",
                username = username_field(view, pub_dress, slug, name_label, true),
                password = field(
                    view.world,
                    Holds::Password,
                    "password",
                    password,
                    "",
                    "name=\"password\" type=\"password\" autocomplete=\"current-password\" required",
                    &eye,
                ),
            ),
        ),
        Step::Register {
            pub_dress,
            slug,
            assignment,
        } => (
            t(
                "Create an account",
                "Створення акаунта",
                "Создание аккаунта",
            ),
            format!(
                "<input type=\"hidden\" name=\"step\" value=\"register\">\
                 <input type=\"hidden\" name=\"assignment\" value=\"{assignment}\">\
                 <p class=\"identity-status\">{free}</p>{username}{password}{confirm}\
                 <p class=\"password-note\">{note}</p><button type=\"submit\">{enter_icon}{submit}</button>",
                assignment = escape(assignment),
                free = t("This name is free.", "Це ім'я вільне.", "Это имя свободно."),
                username = username_field(view, pub_dress, slug, name_label, false),
                password = field(
                    view.world,
                    Holds::Password,
                    "password",
                    password,
                    "",
                    "name=\"password\" type=\"password\" autocomplete=\"new-password\" \
                     minlength=\"8\" maxlength=\"128\" required autofocus",
                    &eye,
                ),
                confirm = field(
                    view.world,
                    Holds::Password,
                    "password_confirm",
                    t(
                        "Repeat the password",
                        "Повторіть пароль",
                        "Повторите пароль"
                    ),
                    "",
                    "name=\"password_confirm\" type=\"password\" autocomplete=\"new-password\" \
                     minlength=\"8\" maxlength=\"128\" required",
                    &eye,
                ),
                note = t(
                    "The password is the key to your account in every product. Keep it in a password manager: without another linked method there is no recovery.",
                    "Пароль — ключ до вашого акаунта в усіх продуктах. Збережіть його в менеджері паролів: без іншого підключеного способу відновлення немає.",
                    "Пароль — ключ к вашему аккаунту во всех продуктах. Сохраните его в менеджере паролей: без другого подключённого способа восстановления нет.",
                ),
                submit = t("Create the account", "Створити акаунт", "Создать аккаунт"),
            ),
        ),
    };
    let (title, subtitle, origin) = if one {
        (
            world_heading(heading),
            format!(
                "<p class=\"world-subtitle\">{}</p>",
                t(
                    "One sign-in page",
                    "Єдина сторінка авторизації",
                    "Единая страница авторизации"
                )
            ),
            world_origin(view.issuer_host),
        )
    } else {
        (heading.to_owned(), String::new(), String::new())
    };
    let body = format!(
        "{kicker}<h1>{title}</h1>{subtitle}{notice}<form class=\"identity-form ecosystem-auth-form\" method=\"post\" action=\"/authorize\"{reaction}>\
         {request}{form}</form>{telegram_sign_in}{origin}",
        kicker = kicker(view.world, Some(view.product)),
    );
    document(
        view.language,
        view.world,
        status,
        heading,
        &body,
        view.redirect_origin,
        Scripts {
            telegram: view.telegram,
            credential_autofill,
            avaia: one,
            telegram_login: false,
        },
    )
}

/// The account name a password manager files the password under. It is the
/// full address in every skin, so one saved entry serves every product; the
/// `slug` skin keeps it out of sight.
fn username_field(
    view: &View<'_>,
    pub_dress: &str,
    slug: &str,
    name_label: &str,
    sign_in: bool,
) -> String {
    let address = escape(pub_dress);
    if sign_in && view.locked_address {
        return field(
            view.world,
            Holds::Address,
            "username",
            name_label,
            "",
            &format!(
                "name=\"pub_dress\" type=\"text\" value=\"{address}\" autocomplete=\"username\" readonly"
            ),
            "",
        );
    }
    // Registration remains bound to the server-assigned address. At sign-in,
    // the cell skin can accept a different saved username; the issuer still
    // validates its full pub_dress and password, including rate limits.
    let hidden = if sign_in && matches!(view.skin, Skin::Cell) {
        String::new()
    } else {
        format!("<input type=\"hidden\" name=\"pub_dress\" value=\"{address}\">")
    };
    match view.skin {
        Skin::Cell => {
            let attributes = if sign_in {
                format!(
                    "name=\"pub_dress\" type=\"text\" value=\"{address}\" \
                     autocomplete=\"username\" autocapitalize=\"none\" autocorrect=\"off\" \
                     spellcheck=\"false\" required"
                )
            } else {
                format!("value=\"{address}\" autocomplete=\"username\" readonly")
            };
            let prefix = if sign_in {
                format!(
                    "<span hidden data-sign-in-prefix>{}</span>",
                    prefix_select('0', &DISCRIMINATORS, view.language)
                )
            } else {
                String::new()
            };
            let input = field(
                view.world,
                Holds::Address,
                "username",
                name_label,
                &prefix,
                &attributes,
                "",
            );
            format!("{hidden}{input}")
        }
        Skin::Slug => format!(
            "{hidden}<p class=\"identity-status\">{} <strong>{}</strong></p>\
             <input id=\"username\" class=\"visually-hidden\" tabindex=\"-1\" aria-hidden=\"true\" \
             value=\"{address}\" autocomplete=\"username\" {}>",
            escape(name_label),
            escape(slug),
            if sign_in { "" } else { "readonly" }
        ),
    }
}

fn prefix_select(selected: char, prefixes: &[char], language: Language) -> String {
    let label = language.pick("Prefix", "Префікс", "Префикс");
    let options: String = prefixes
        .iter()
        .map(|prefix| {
            let mark = if *prefix == selected { " selected" } else { "" };
            format!("<option value=\"{prefix}\"{mark}>0x{prefix}</option>")
        })
        .collect();
    format!("<select name=\"prefix\" aria-label=\"{label}\">{options}</select>")
}

pub fn error_page(
    language: Language,
    world: World,
    status: StatusCode,
    message: Message,
) -> Response {
    let heading = language.pick("Sign in", "Вхід", "Вход");
    let reaction = if world == World::OneX {
        r#" data-avaia-mood="sad""#
    } else {
        ""
    };
    let body = format!(
        "{kicker}<h1>{heading}</h1><p class=\"identity-error\" role=\"alert\"{reaction}>{}</p>",
        message.text(language),
        kicker = kicker(world, None),
    );
    document(
        language,
        world,
        status,
        heading,
        &body,
        "",
        Scripts::default(),
    )
}

/// What the Telegram sign-in page carries to its script.
pub(crate) struct TelegramLogin<'a> {
    pub client_id: &'a str,
    pub redirect_uri: &'a str,
    pub state: &'a str,
    pub nonce: &'a str,
    pub cancel_href: &'a str,
    pub redirect_origin: &'a str,
}

/// The 0x1 Telegram sign-in step. It has no password field: the button opens
/// Telegram's own window, and the script posts back what Telegram signed.
pub(crate) fn telegram_login_page(language: Language, login: &TelegramLogin<'_>) -> Response {
    let t = |en: &'static str, uk: &'static str, ru: &'static str| language.pick(en, uk, ru);
    let heading = t("Sign in to 0x1", "Увійти в 0x1", "Вход в 0x1");
    let body = format!(
        "{kicker}<h1>{heading}</h1>\
         <form id=\"telegram-login\" method=\"post\" action=\"{action}\" data-client-id=\"{client_id}\" \
         data-nonce=\"{nonce}\">\
         <input type=\"hidden\" name=\"state\" value=\"{state}\">\
         <input type=\"hidden\" name=\"id_token\" value=\"\">\
         <button type=\"button\" class=\"world-primary\" hidden>{ICON_TELEGRAM}{open}</button>\
         <p class=\"identity-error\" role=\"alert\" data-telegram-failure hidden>{failed}</p>\
         <noscript><p class=\"identity-error\">{no_script}</p></noscript>\
         </form><a class=\"world-secondary\" href=\"{cancel}\">{cancel_label}</a>",
        kicker = kicker(World::OneX, Some("0x1")),
        action = escape(login.redirect_uri),
        client_id = escape(login.client_id),
        nonce = escape(login.nonce),
        state = escape(login.state),
        cancel = escape(login.cancel_href),
        open = t("Open Telegram", "Відкрити Telegram", "Открыть Telegram"),
        failed = t(
            "Telegram did not confirm the sign-in. Allow the pop-up window and try again.",
            "Telegram не підтвердив вхід. Дозвольте спливне вікно і спробуйте ще раз.",
            "Telegram не подтвердил вход. Разрешите всплывающее окно и попробуйте ещё раз.",
        ),
        no_script = t(
            "Signing in with Telegram needs JavaScript.",
            "Для входу через Telegram потрібен JavaScript.",
            "Для входа через Telegram нужен JavaScript.",
        ),
        cancel_label = t("Back", "Назад", "Назад"),
    );
    document(
        language,
        World::OneX,
        StatusCode::OK,
        heading,
        &body,
        login.redirect_origin,
        Scripts {
            telegram_login: true,
            ..Scripts::default()
        },
    )
}

/// What the password change page shows.
pub enum PasswordStep<'a> {
    /// The form, with the address it was opened or posted with.
    Form { pub_dress: &'a str },
    /// The password changed; every product was told to sign the person out.
    Changed,
}

/// The password change page (`/password`). The person proves the current
/// password and chooses a new one; AIS then tells every product that knows
/// them, which ends their sessions there.
pub fn password_page(
    language: Language,
    world: World,
    product: Option<&str>,
    client_id: Option<&str>,
    status: StatusCode,
    message: Option<Message>,
    step: PasswordStep<'_>,
) -> Response {
    let t = |en: &'static str, uk: &'static str, ru: &'static str| language.pick(en, uk, ru);
    let one = world == World::OneX;
    let enter_icon = if one { ICON_ENTER } else { "" };
    let heading = t("Change the password", "Зміна пароля", "Смена пароля");
    let kicker = kicker(world, product);
    let notice = message
        .map(|message| {
            format!(
                "<p class=\"identity-error\" role=\"alert\">{}</p>",
                message.text(language)
            )
        })
        .unwrap_or_default();
    let content = match step {
        PasswordStep::Form { pub_dress } => format!(
            "<p class=\"identity-status\">{why}</p>{notice}\
             <form class=\"identity-form ecosystem-auth-form\" method=\"post\" action=\"/password\">\
             <input type=\"hidden\" name=\"client_id\" value=\"{client}\">{address}{current}{new}{confirm}\
             <button type=\"submit\">{enter_icon}{submit}</button></form>",
            why = t(
                "Changing the password signs you out on every device, in every product. Sign in again with the new one.",
                "Зміна пароля завершить вхід на всіх пристроях у всіх продуктах. Увійдіть знову з новим паролем.",
                "Смена пароля завершит вход на всех устройствах во всех продуктах. Войдите снова с новым паролем.",
            ),
            client = escape(client_id.unwrap_or("")),
            address = field(
                world,
                Holds::Address,
                "pub_dress",
                "pub_dress",
                "",
                &format!(
                    "name=\"pub_dress\" value=\"{}\" autocomplete=\"username\" autocapitalize=\"none\" \
                     spellcheck=\"false\" required",
                    escape(pub_dress)
                ),
                "",
            ),
            current = field(
                world,
                Holds::Password,
                "password",
                t("Current password", "Поточний пароль", "Текущий пароль"),
                "",
                "name=\"password\" type=\"password\" autocomplete=\"current-password\" required",
                "",
            ),
            new = field(
                world,
                Holds::Password,
                "new_password",
                t("New password", "Новий пароль", "Новый пароль"),
                "",
                "name=\"new_password\" type=\"password\" autocomplete=\"new-password\" \
                 minlength=\"8\" maxlength=\"128\" required",
                "",
            ),
            confirm = field(
                world,
                Holds::Password,
                "new_password_confirm",
                t(
                    "Repeat the new password",
                    "Повторіть новий пароль",
                    "Повторите новый пароль"
                ),
                "",
                "name=\"new_password_confirm\" type=\"password\" autocomplete=\"new-password\" \
                 minlength=\"8\" maxlength=\"128\" required",
                "",
            ),
            submit = t("Change the password", "Змінити пароль", "Сменить пароль"),
        ),
        PasswordStep::Changed => format!(
            "<p class=\"identity-status\" role=\"status\">{}</p>",
            t(
                "The password is changed. Every device is being signed out; sign in again with the new password.",
                "Пароль змінено. Усі пристрої виходять з акаунта; увійдіть знову з новим паролем.",
                "Пароль изменён. Все устройства выходят из аккаунта; войдите снова с новым паролем.",
            )
        ),
    };
    let reaction = if one && !status.is_success() {
        r#" data-avaia-mood="sad""#
    } else {
        ""
    };
    let body = format!("{kicker}<h1{reaction}>{heading}</h1>{content}");
    document(
        language,
        world,
        status,
        heading,
        &body,
        "",
        Scripts::default(),
    )
}

/// Visible 0x1 entry for direct browser visits without an OIDC transaction.
/// The fixed host route starts the normal Core-owned state/nonce/PKCE flow;
/// AIS itself never creates a login transaction from an untrusted URL.
pub fn product_entry(language: Language, issuer_host: &str) -> Response {
    let heading = language.pick("Sign in to 0x1", "Увійти в 0x1", "Вход в 0x1");
    let explanation = language.pick(
        "For your Bond's security, 0x1 must start a one-time sign-in request before you enter your password.",
        "Для захисту вашого Bond застосунок 0x1 має створити одноразовий запит на вхід до введення пароля.",
        "Для защиты вашего Bond приложение 0x1 должно создать одноразовый запрос на вход до ввода пароля.",
    );
    let action = language.pick(
        "Continue through 0x1",
        "Продовжити через 0x1",
        "Продолжить через 0x1",
    );
    let note = language.pick(
        "If sign-in is not available, return to 0x1. Do not create another Bond to work around it.",
        "Якщо вхід недоступний, поверніться до 0x1. Не створюйте іншого Bond для обходу цього кроку.",
        "Если вход недоступен, вернитесь в 0x1. Не создавайте другого Bond для обхода этого шага.",
    );
    let body = format!(
        r#"{kicker}<h1>{title}</h1>
           <p class="identity-status">{explanation}</p>
           <p><a class="text-action world-primary" href="https://nilx.one/api/v1/auth/aiaiaiai/start?return=%2F">{ICON_ENTER}{action}</a></p>
           <p class="identity-status">{note}</p>{origin}"#,
        kicker = kicker(World::OneX, Some("0x1")),
        title = world_heading(heading),
        origin = world_origin(issuer_host),
    );
    document(
        language,
        World::OneX,
        StatusCode::OK,
        heading,
        &body,
        "",
        Scripts::default(),
    )
}

/// The entry a product names in the registry (`/<path>`). An address-bar
/// visit has no sign-in request, so it sends the person to the product,
/// which starts one. Like the 0x1 entry, it never creates a code, a form,
/// a cookie or a redirect of its own.
pub fn client_entry(
    language: Language,
    issuer_host: &str,
    client: &crate::config::Client,
    entry: &crate::config::Entry,
) -> Response {
    let product = escape(&client.name);
    let named =
        |en: &str, uk: &str, ru: &str| language.pick(en, uk, ru).replace("{product}", &product);
    let heading = named(
        "Sign in to {product}",
        "Вхід до {product}",
        "Вход в {product}",
    );
    let explanation = named(
        "For your account's security, {product} must start a one-time sign-in request before you enter your password.",
        "Для захисту вашого акаунта {product} має створити одноразовий запит на вхід до введення пароля.",
        "Для защиты вашего аккаунта {product} должен создать одноразовый запрос на вход до ввода пароля.",
    );
    let action = named(
        "Continue through {product}",
        "Продовжити через {product}",
        "Продолжить через {product}",
    );
    let note = named(
        "If sign-in is not available, return to {product}. Do not create another account to work around it.",
        "Якщо вхід недоступний, поверніться до {product}. Не створюйте іншого акаунта для обходу цього кроку.",
        "Если вход недоступен, вернитесь в {product}. Не создавайте другого аккаунта для обхода этого шага.",
    );
    let body = format!(
        r#"<p class="surface-kicker">{ICON_MARK}<span class="world-wordmark">aiaiaiai AIS × </span><span class="auth-product-name">{product}</span></p><h1>{heading}</h1>
           <p class="identity-status">{explanation}</p>
           <p><a class="text-action world-primary" href="{start}">{ICON_ENTER}{action}</a></p>
           <p class="identity-status">{note}</p><p class="world-origin">{ICON_LINK}<span>{host}/{path}</span></p>"#,
        start = escape(entry.start_uri.as_str()),
        host = escape(issuer_host),
        path = escape(&entry.path),
    );
    document(
        language,
        World::of(&client.client_id),
        StatusCode::OK,
        &heading,
        &body,
        "",
        Scripts::default(),
    )
}

pub fn landing() -> Response {
    let body = "<p class=\"surface-kicker\">aiaiaiai AIS</p><h1>Sign in from a product</h1>\
                <p class=\"identity-status\">Products send you here when you sign in.</p>";
    document(
        Language::English,
        World::Ecosystem,
        StatusCode::OK,
        "aiaiaiai AIS",
        body,
        "",
        Scripts::default(),
    )
}

/// The page's own address under the panel: a plain fact, not a link out.
fn world_origin(issuer_host: &str) -> String {
    format!(
        "<p class=\"world-origin\">{ICON_LINK}<span>{}/0x1</span></p>",
        escape(issuer_host)
    )
}

/// The pictures of the 0x1 world (`static/world/README.md`), by the name the
/// stylesheet asks for.
macro_rules! world_pictures {
    ($($name:literal),* $(,)?) => {
        &[$(($name, include_bytes!(concat!("../static/world/", $name)) as &[u8])),*]
    };
}
pub const WORLD_PICTURES: &[(&str, &[u8])] = world_pictures![
    "avaia.webp",
    "kyiv-far.webp",
    "kyiv-near.webp",
    "kyiv-wide.webp",
    "kyiv-hologram.webp",
    "petersburg-far.webp",
    "petersburg-near.webp",
    "petersburg-wide.webp",
    "petersburg-hologram.webp",
];

/// The evening city behind the 0x1 panel. The page's language picks the city.
fn world_place(language: Language) -> &'static str {
    language.pick("kyiv", "kyiv", "petersburg")
}

/// What keeps the 0x1 panel company: the golden orbit around it and the Avaia
/// on watch. Her face is live, so her mood can change; the rest is a picture.
const WORLD_COMPANIONS: &str = concat!(
    "<div class=\"world-companions\" aria-hidden=\"true\">",
    "<svg class=\"world-orbit\" viewBox=\"0 0 100 100\" preserveAspectRatio=\"none\">",
    "<path d=\"M12 40C-14 40-30 50-26 62S-8 86 6 92\"/>",
    "<path d=\"M92 66C104 70 110 78 108 85S98 95 86 98\"/>",
    "<path class=\"world-spark\" pathLength=\"100\" d=\"M12 40C-14 40-30 50-26 62S-8 86 6 92\"/>",
    "<path class=\"world-spark\" pathLength=\"100\" d=\"M92 66C104 70 110 78 108 85S98 95 86 98\"/>",
    "</svg>",
    "<div class=\"world-avaia\"><span></span><span></span></div>",
    "</div>",
);

const ICON_MARK: &str = "<svg class=\"world-mark\" viewBox=\"0 0 24 24\" aria-hidden=\"true\">\
    <path d=\"M4 10v4M8 7v10M12 4v16M16 7v10M20 10v4\"/></svg>";
const ICON_USER: &str = "<svg viewBox=\"0 0 24 24\" aria-hidden=\"true\">\
    <circle cx=\"12\" cy=\"8\" r=\"4\"/><path d=\"M4 21c1.5-4 4.5-6 8-6s6.5 2 8 6\"/></svg>";
const ICON_LOCK: &str = "<svg viewBox=\"0 0 24 24\" aria-hidden=\"true\">\
    <rect x=\"5\" y=\"10\" width=\"14\" height=\"11\" rx=\"2\"/><path d=\"M8 10V7a4 4 0 0 1 8 0v3M12 14v3\"/></svg>";
const ICON_ENTER: &str = "<svg viewBox=\"0 0 24 24\" aria-hidden=\"true\">\
    <path d=\"M14 4h4a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2h-4M3 12h12M11 8l4 4-4 4\"/></svg>";
const ICON_EYE: &str = "<svg viewBox=\"0 0 24 24\" aria-hidden=\"true\">\
    <path d=\"M2.5 12C5 7.8 8.2 5.7 12 5.7s7 2.1 9.500 6.300C19 16.200 15.800 18.300 12 18.300S5 16.200 2.500 12Z\"/>\
    <circle cx=\"12\" cy=\"12\" r=\"3\"/><path class=\"world-eye__shut\" d=\"M4 4l16 16\"/></svg>";
const ICON_TELEGRAM: &str = "<svg viewBox=\"0 0 24 24\" aria-hidden=\"true\">\
    <path class=\"world-plane\" d=\"M21.700 3.300 2.900 10.600c-.9.4-.9 1.200-.1 1.500l4.700 1.500 1.800 5.700c.2.7 1 .9 1.500.4l2.700-2.500 4.900 3.600c.7.5 1.500.2 1.700-.7l3-15.500c.200-1-.5-1.600-1.400-1.300ZM9 14.100l8.900-6.700-7.200 7.700-.4 3.300Z\"/></svg>";
const ICON_LINK: &str = "<svg viewBox=\"0 0 24 24\" aria-hidden=\"true\">\
    <path d=\"M10 14a4 4 0 0 0 6 0l3-3a4 4 0 0 0-6-6l-1 1M14 10a4 4 0 0 0-6 0l-3 3a4 4 0 0 0 6 6l1-1\"/></svg>";

const CREDENTIAL_SCRIPT_TAG: &str =
    "<script src=\"/static/credential-autofill.js\" defer></script>";

pub const CREDENTIAL_AUTOFILL_SCRIPT: &str = include_str!("../static/credential-autofill.js");

const TELEGRAM_SCRIPTS: &str = "<script src=\"https://telegram.org/js/telegram-web-app.js\"></script>\
    <script src=\"/static/telegram.js\"></script>";

/// Copies Telegram's signed initData into every form of a Telegram chat login.
/// Outside Telegram it does nothing and the field stays empty.
pub const TELEGRAM_FORM_SCRIPT: &str = r#"(function () {
  var app = window.Telegram && window.Telegram.WebApp;
  if (!app || !app.initData) { return; }
  app.ready();
  app.expand();
  var fields = document.querySelectorAll('input[name="telegram_init_data"]');
  for (var i = 0; i < fields.length; i += 1) { fields[i].value = app.initData; }
})();
"#;

/// The scripts a page carries. They also decide its `script-src`, so the
/// markup and the CSP cannot disagree. Pages without a form carry none.
#[derive(Clone, Copy, Default)]
pub(crate) struct Scripts {
    /// Telegram's Mini App SDK and the script that copies its initData.
    telegram: bool,
    /// The same-origin password-manager AutoFill script of the sign-in step.
    credential_autofill: bool,
    avaia: bool,
    /// Telegram's Login library and the script that posts its ID token, for
    /// the Telegram sign-in page, which has no password field.
    telegram_login: bool,
}

impl Scripts {
    fn tags(self) -> String {
        format!(
            "{}{}{}{}",
            if self.telegram { TELEGRAM_SCRIPTS } else { "" },
            if self.credential_autofill {
                CREDENTIAL_SCRIPT_TAG
            } else {
                ""
            },
            if self.avaia {
                r#"<script src="/static/0x1-avaia.js" defer></script>"#
            } else {
                ""
            },
            if self.telegram_login {
                concat!(
                    r#"<script src="https://oauth.telegram.org/js/telegram-login.js" defer></script>"#,
                    r#"<script src="/static/telegram-login.js" defer></script>"#
                )
            } else {
                ""
            },
        )
    }

    fn policy(self) -> &'static str {
        if self.telegram {
            "script-src 'self' https://telegram.org; "
        } else if self.telegram_login {
            "script-src 'self' https://oauth.telegram.org; "
        } else if self.credential_autofill || self.avaia {
            "script-src 'self'; "
        } else {
            ""
        }
    }
}

pub(crate) fn document(
    language: Language,
    world: World,
    status: StatusCode,
    title: &str,
    body: &str,
    redirect_origin: &str,
    scripts: Scripts,
) -> Response {
    let lang = language.pick("en", "uk", "ru");
    let one = world == World::OneX;
    let place = world_place(language);
    let html = format!(
        "<!doctype html><html lang=\"{lang}\"{root_class}><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"{viewport}\">\
         <meta name=\"referrer\" content=\"no-referrer\">{theme}<title>{title} · aiaiaiai AIS</title>\
         <link rel=\"stylesheet\" href=\"/static/auth.css\"></head>\
         <body{class}>{scene}<main class=\"ecosystem-auth-panel\">{body}{companions}</main>{hologram}{scripts}</body></html>",
        root_class = if one { " class=\"world-0x1-root\"" } else { "" },
        viewport = if one {
            "width=device-width, initial-scale=1, viewport-fit=cover"
        } else {
            "width=device-width, initial-scale=1"
        },
        theme = if one {
            "<meta name=\"theme-color\" content=\"#3d4778\">"
        } else {
            ""
        },
        class = if one { " class=\"world-0x1\"" } else { "" },
        scene = if one {
            format!("<div class=\"world-scene world-scene--{place}\" aria-hidden=\"true\"></div>")
        } else {
            String::new()
        },
        companions = if one { WORLD_COMPANIONS } else { "" },
        hologram = if one {
            format!(
                "<div class=\"world-hologram\" aria-hidden=\"true\"><div class=\"world-map world-map--{place}\">{}</div></div>",
                language.pick("<span>Kyiv</span>", "<span>Київ</span>", "")
            )
        } else {
            String::new()
        },
        scripts = scripts.tags(),
    );
    let mut response = (status, html).into_response();
    let headers = response.headers_mut();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    secure_headers(headers);
    // Browsers apply form-action to the redirect after the post, so the
    // client's own origin is an allowed destination.
    // A Telegram chat login also runs Telegram's Mini App SDK and the one
    // script that copies its initData into the form; 0x1 forms also run the
    // local Avaia adapter. AutoFill is enabled separately.
    let script = scripts.policy();
    // Only the 0x1 world has pictures, and they are this origin's own.
    let pictures = if one { "img-src 'self'; " } else { "" };
    let csp = format!(
        "default-src 'none'; {script}style-src 'self'; font-src 'self'; {pictures}form-action 'self' {redirect_origin}; \
         frame-ancestors 'none'; base-uri 'none'"
    );
    if let Ok(value) = HeaderValue::from_str(csp.trim()) {
        headers.insert("content-security-policy", value);
    }
    response
}

pub fn secure_headers(headers: &mut HeaderMap) {
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert("x-frame-options", HeaderValue::from_static("DENY"));
    headers.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
}

pub fn escape(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            other => escaped.push(other),
        }
    }
    escaped
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_markup() {
        assert_eq!(
            escape("<a href=\"x\">'&'</a>"),
            "&lt;a href=&quot;x&quot;&gt;&#39;&amp;&#39;&lt;/a&gt;"
        );
    }
}
