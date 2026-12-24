/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef PROJECTVAULT_NAVICON_H
#define PROJECTVAULT_NAVICON_H

namespace ProjectVault
{
// The icons renderNavIcon() draws (VaultIcons.h). On its own so that ItemTypes needs no GUI headers.
enum class NavIcon
{
    Vault,
    Services,
    Audit,
    Projects,
    ProjectItem,
    Settings,
    ThemeSun,
    ThemeMoon,
    Lock,
    CollapseLeft,
    ExpandRight,
    ChevronDown,
    ChevronRight,
    Overview,
    AllItems,
    Login,
    ApiKey,
    SshCert,
    EnvBundle,
    RecoveryCodes,
    SecureNote,
    App,
    KeyGenerator,
    Search,
    Plus,
    Avatar,
    Edit,
    Copy,
    Eye,
    EyeOff,
    Terminal,
    Payment
};
} // namespace ProjectVault

#endif
