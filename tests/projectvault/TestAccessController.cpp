/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "AccessController.h"

#include <cstdlib>
#include <iostream>

using ProjectVault::AccessController;
using ProjectVault::SecretAction;

void require(bool condition, const char* message)
{
    if (!condition) {
        std::cerr << message << '\n';
        std::exit(EXIT_FAILURE);
    }
}

int main()
{
    AccessController access;
    auto claude = access.begin("claude", SecretAction::Reveal);
    require(access.consume(claude, "claude", SecretAction::Reveal), "Current approved reveal was rejected");
    require(!access.consume(claude, "claude", SecretAction::Reveal), "An approval was used twice");

    claude = access.begin("claude", SecretAction::Reveal);
    auto elevenLabs = access.begin("elevenlabs", SecretAction::Reveal);
    require(!access.consume(claude, "claude", SecretAction::Reveal), "A callback survived the record switch");
    require(!access.consume(elevenLabs, "claude", SecretAction::Reveal), "An approval crossed records");
    require(!access.consume(elevenLabs, "elevenlabs", SecretAction::Copy), "A reveal approval authorized a copy");
    require(access.consume(elevenLabs, "elevenlabs", SecretAction::Reveal), "New record did not accept fresh approval");

    claude = access.begin("claude", SecretAction::Edit);
    access.invalidate();
    require(!access.consume(claude, "claude", SecretAction::Edit), "An approval survived invalidation");
    require(access.begin("", SecretAction::Reveal) == 0, "An empty record acquired an approval request");
    require(!access.consume(0, "", SecretAction::Reveal), "An invalid request was accepted");

    claude = access.begin("claude", SecretAction::Delete);
    const auto retry = access.begin("claude", SecretAction::Delete);
    require(!access.consume(claude, "claude", SecretAction::Delete), "A retry accepted an old callback");
    require(access.consume(retry, "claude", SecretAction::Delete), "A current retry was rejected");

    std::cout << "Access request lifecycle passed\n";
    return EXIT_SUCCESS;
}
