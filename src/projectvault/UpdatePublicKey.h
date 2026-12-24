/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef PROJECTVAULT_UPDATEPUBLICKEY_H
#define PROJECTVAULT_UPDATEPUBLICKEY_H

// The Ed25519 public key that every update must be signed with (64 hex digits). This is the only place it
// lives. Empty turns updates off. New-VaultwerkUpdateKey.ps1 writes this file. Changing the key strands every
// installed copy: they only accept updates signed by the key they were built with.
namespace ProjectVault
{
inline constexpr char UpdatePublicKeyHex[] = "123e7d790a6bfb575197b68c24a0ba7d7581481734902ffc27e953fbd8e151e2";
} // namespace ProjectVault

#endif
