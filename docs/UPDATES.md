# Updates approved on your phone

agent-auth on a computer is updated when a phone you named approves one exact
version, and in no other way short of `sudo` at that computer. Nobody has to
sit at it. The broker, the relay, the updater and the Chrome extension's files
are covered. The Mac approver app is not yet, and the iPhone app updates
through TestFlight.

## What it is against

Updating means replacing the code that holds your vault. Whoever decides what
gets installed decides everything. Before this, that was whoever could write
to the checkout you ran the installer from (any program running as you, so
also an agent), or push to the repository.

Two separate things now have to agree:

1. **Where it comes from.** Only the newest commit on one branch of one
   repository, both in a file only root can change.
2. **Who said so.** A signature by your phone's key, behind Face ID, on that
   exact version. Not "yes, update", but: this computer, from this commit, to
   that commit, these bytes (SHA-256).

| Someone who controls | can | cannot |
|---|---|---|
| the agent, or any program running as you | nothing here | start, choose or change an update |
| the relay or the network | delay or drop messages | forge or alter an approval |
| the broker's account | take a phone off the updater's list; ask the updater to look; hand it messages, which it checks; describe an update wrongly to the phone | install anything; put a phone on that list; hide from the phone that a version is not on the branch, since the phone asks GitHub too |
| the GitHub repository | offer a bad version, with a friendly title | install it, unless you approve it |
| the phone, unlocked by you | install what is on the branch | install anything else |

**What is left is the last line but one.** If someone takes over the
repository and you approve what they pushed, it gets installed. No signature
helps there: the approval says that you agreed, not that the code is good. The
phone helps you notice. It lists what changed since your version, whether the
tests passed, and whether outside packages, the installer or the updater
change. Approve what you expect to see, and not what you do not.

## How an update goes

1. On the phone: the computer, **Updates**, **Look for a newer version**. The
   computer never looks by itself.
2. The updater asks GitHub for the newest commit on the branch, checks that it
   builds on the installed one, and downloads it. The archive stays in a
   folder only root can open, so what you approve is what is already there.
3. The phone shows it. It asks GitHub on its own as well: is this version
   really on the branch, and what changes from the version the approval will
   name as the installed one? If the answers differ it says so and offers no
   button. If GitHub does not know the installed version, nothing can be
   compared, and the phone says that instead of "checked".
4. **Install with Face ID.** One prompt signs the approval.
5. The updater checks the signature, builds the new version beside the running
   one, and tries whether it starts. Only then does it change over, by turning
   one link, and restarts the relay and the broker.
6. If they do not answer, it turns the link back and says so on the phone.
   The same if the broker answers but no longer takes calls from the relay,
   where it did before: no phone could reach this computer to mend it.
   The version before also stays, for **Go back to it…**.

A sign-in under way during step 5 is interrupted.

If the power fails in the middle, the updater runs at the next start and puts
things in order. Before step 5 nothing had changed, and the phone asks you to
approve again. After it, the updater finds out whether the new version works
and keeps it or goes back.

## Who does what

| Part | Runs as | Does |
|---|---|---|
| Phone | you | decides, signs |
| Broker (`admin_api/update_ops.py`, `updates.py`) | `_agentauth` | carries messages both ways. Its own checks only make for quicker answers |
| Updater (`scripts/updater.py`, installed at `/opt/agent-auth/updater`) | root | checks the signature against its own list of phones; downloads, changes over, changes back |
| Builds | `_agentauthbuild`, which owns nothing | everything that runs code of the new version, or reads what the network sent with a complicated program |

Things that were decided on purpose:

- **The updater does not believe the broker.** It has its own list of phones,
  and a phone gets on it only with a proof the broker cannot make (see "Which
  phones"). A broker that was taken over cannot use updates to become root. An update does not clean up after one, though: it
  replaces the code, and what an intruder left in the broker's own account
  (its data files, other programs, jobs with cron) can outlast it. If you
  think the broker was taken over, remove its account and set up again.
- **No code of a new version runs as root.** It is built by the build account,
  handed over as data (a tar), and that account's programs are killed. Root
  writes the files out anew, as plain ones: no links out, no second names, no
  special permissions, and nothing the build account set on its own copies,
  such as a Mac's access control lists, or still holds open. Jobs it left with
  cron, launchd or systemd are removed as well.
- **Except the updater itself.** It is one file, using Python's standard
  library and the system's `openssl` and `curl`. An update can replace it;
  otherwise you would have to go to the computer for that. The approval then
  has to say so (`updater_changes`, signed), the phone points it out, and the
  new one must pass its own test first.
- **An approval works once,** for five minutes, from one version to another.
- **Only forward.** A branch that was rewound or rewritten is not offered:
  putting an old version with a known hole back in place looks just like that.
  Going back is possible only to the one version that was here before. A
  repository that was deleted and made anew is not believed either: once
  GitHub knew the installed version, it has to go on knowing it.
- **Everything has a hash.** The outside packages are pinned in
  `requirements.lock`, which is part of what you approve. The build tool is
  now pinned too (`requirements-build.lock`); before, pip fetched whatever
  version of setuptools was newest and ran it.

## Which phones

A phone you trust with sign-ins can approve updates too, each with Face ID.
There is nothing separate to set up. In separate-user mode
([SEPARATE_USER.md](SEPARATE_USER.md)) the installer puts the updater in
place, and a phone gets on its list in one of two ways:

1. **You pair it at the computer:** `agent-auth pair`, your password, scan. The
   code on the screen holds a one-time secret. Here the updater makes it, not
   the broker, and the phone's answer proves that it saw that secret. The
   broker gets the secret only after a phone has answered, so it cannot answer
   in a phone's place. A phone that was paired before gets on the list by
   scanning such a code again; nothing else changes for it.
2. **A phone on the list confirms it.** A second phone counts for sign-ins only
   once the first one has scanned the code on its screen and signed for its key
   ("Devices" in the app). The updater checks the same signature itself.
   Phones confirmed before the computer had this version get on the list when
   their Updates screen is opened.

The broker's own list of paired phones is not enough. If the updater believed
it, a broker that was taken over could add a phone of its own and with it
become root. A phone that is removed comes off the updater's list as well, and
an older signature does not bring it back. (The updater knows of removals since
it handles phones this way, not of earlier ones.)

What this rests on:

- Whoever can see the screen while you pair could answer the code before you do.
  That can be a program running as you, and so the agent: do not pair while one
  is at work. Only one answer counts, and pairing prints the name and the code of the phone it allowed: if that is not
  yours, remove it (`agent-auth devices --remove`) and find out who it was.
- A phone's signature for another phone does not name the computer. One that you
  confirmed on another computer of yours could be put on this one's list too.
- The broker can take phones off the list, also yours. That stops updates, as it
  could anyway by not passing on what your phone says. Pairing again at the
  computer mends it.
- Macs approve sign-ins but not updates.

`--no-updates` for the installer leaves the updater out, also on later runs,
until `--updates`. That forgets the updater's list, removals too, so unpair a
lost phone first rather than only replacing it. To bring a computer up
to date from a version before this, or where only the 16-letter code on the
phone's Updates screen is offered, name the phone from a fresh clone:

```bash
git clone https://github.com/TOOPRICEYY/agent-auth && cd agent-auth
sudo scripts/install-separate-user.sh --updates-from ABCD-EFGH-IJKL-MNOP
```

That code stands for the phone's key and is worked out on the phone, so it too
needs no trust in the broker. It replaces the list by that one phone, which is
what you want after losing one. Use a fresh clone: the script you run as root is
the thing you trust.

## The Chrome extension

agent-auth keeps the extension's files in `/opt/agent-auth/chrome-extension`,
which only root can write and which stays at the same address. After an update
the extension notices that its files are newer and reloads itself, when no
sign-in is under way. It stays linked to your phone.

Google Chrome does not let another program install an extension that is not
from its store, so the first time takes a person: `chrome://extensions`,
Developer mode on, **Load unpacked**, that folder. If it was loaded from
another folder before, load it from this one instead. The Updates screen says
which linked Chromes run the current files and which were loaded from
somewhere updates do not reach. Leave Developer mode on: with it off, Chrome
does not start extensions loaded this way. Before the extension reloads
itself, agent-auth reads in Chrome's settings files whether it is on. If it is
off, or cannot be told, the extension keeps running its old files and the
Updates screen says so, since a reload would leave that Chrome without
agent-auth until someone sat down at it. Chrome writes a change
of that setting down about ten seconds late, so an update that lands right
after it was turned off can still do that.

## Keeping it working

- `compat.json` holds the oldest iPhone build that works with this version.
  Raise it in the same pull request as a change that older apps cannot follow.
  The phone then asks you to update the app first, and does not install. It is
  about signing in: an app from before the Updates screen can still approve
  sign-ins, it only cannot start an update.
- What an update can change is the code. Accounts, `sudoers` and the services'
  definitions are the installer's, and need it to be run again. The phone says
  when the installer changed.
- The updater's log is `/var/log/agent-auth-updater.log` on a Mac, and
  `journalctl -u agent-auth-updater` on Linux.

## Tested how

`tests/updates_e2e.py` (root, in CI) installs for real and then plays
each part of the table above: forged, altered, expired, repeated and misplaced
approvals, a swapped archive, a rewound branch, a version that does not start
and one that dies. `tests/test_updates.py` and
`apps/mobile/src/__tests__/updates.test.ts` cover the rules, and
`tests/test_extension_reload.py` the extension in Chromium. The first of
these also runs on a Mac of GitHub's (`mac-updates.yml`), with launchd, macOS
accounts and the system's `openssl`.
