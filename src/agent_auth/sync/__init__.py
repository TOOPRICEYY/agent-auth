"""Vault sync between your own computers, over Tailscale.

What moves: the vault file, which is ciphertext plus labels. No key that can
open it ever leaves a phone, so sync needs integrity far more than it needs
secrecy.

Three layers, each covering what the one below cannot:

1. Tailscale (WireGuard) encrypts the traffic and limits who can connect to
   devices in your tailnet. The listener binds to the tailnet address only and
   refuses any other source address, so it does not exist on your LAN or the
   internet.
2. Every message is signed with a per-machine sync key, exchanged once with a
   pasted invite code. Being on the tailnet is therefore not enough to sync:
   a shared or compromised tailnet node that was never invited is ignored.
3. The vault's own encryption. Even an invited peer that turns hostile reads
   nothing. What it can do is delete entries or add its own, which is the
   unavoidable power of anything allowed to write to a shared store.

Merging is conflict-free (see vault.local.merge), which also makes the
protocol forgiving: a lost, repeated or replayed message cannot corrupt
anything, because merging the same data twice changes nothing and deletions
are never undone.

Files in ~/.agent-auth: sync.json (this machine's sync id), sync_key.pem,
peers.json, and sync_invite.json while an invite is open.
"""

PORT = 19877
