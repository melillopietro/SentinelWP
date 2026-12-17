"""Extensions that ship with Joomla itself.

One list for the scanner (which leaves core extensions out of the inventory)
and for the NVD client (which does not file a core CVE under an extension).
"""
from __future__ import annotations

import re

JOOMLA_CORE_COMPONENTS = frozenset({
    "com_content", "com_users", "com_user", "com_contact", "com_finder", "com_search", "com_wrapper",
    "com_newsfeeds", "com_tags", "com_banners", "com_config", "com_media", "com_ajax", "com_fields",
    "com_mailto", "com_privacy", "com_actionlogs", "com_modules", "com_menus", "com_categories",
    "com_contenthistory", "com_associations", "com_weblinks", "com_poll", "com_login",
    "com_installer", "com_admin", "com_templates", "com_plugins", "com_languages", "com_redirect",
    "com_messages", "com_checkin", "com_cache", "com_postinstall", "com_joomlaupdate", "com_workflow",
    "com_scheduler", "com_mails", "com_guidedtours",
})
JOOMLA_CORE_MODULES = re.compile(
    r"^mod_(menu|custom|breadcrumbs|login|articles\w*|search|finder|languages|footer|random_image|"
    r"related_items|tags_\w+|banners|feed|syndicate|whosonline|wrapper|stats|users_latest|"
    r"mainmenu|latestnews|mostread|newsflash|archive|categories|category|poll)$")
JOOMLA_CORE_PLUGINS = frozenset(
    f"{group}/{name}" for group, names in {
        "system": "cache debug sef log redirect languagefilter remember logout highlight stats fields "
                  "actionlogs privacyconsent jooa11y webauthn skipto guidedtours shortcut accessibilitycheck",
        "content": "emailcloak loadmodule pagebreak pagenavigation vote joomla finder fields contact confirmconsent",
        "editors": "tinymce codemirror none",
        "captcha": "recaptcha recaptcha_invisible",
    }.items() for name in names.split()
)
JOOMLA_CORE_TEMPLATES = frozenset({"protostar", "beez3", "beez_20", "beez5", "cassiopeia", "atum", "isis",
                                   "hathor", "system", "rhuk_milkyway", "ja_purity"})


def is_core_token(token: str) -> bool:
    """True for a core com_/mod_/plg_ name as it appears in a CVE description
    ("plg_system_cache" is the plugin system/cache)."""
    token = token.lower()
    if token.startswith("com_"):
        return token in JOOMLA_CORE_COMPONENTS
    if token.startswith("mod_"):
        return bool(JOOMLA_CORE_MODULES.match(token))
    if token.startswith("plg_"):
        group, _, name = token[4:].partition("_")
        return f"{group}/{name}" in JOOMLA_CORE_PLUGINS
    return False
