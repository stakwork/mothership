# Baklava, copied

[stakwork/baklava](https://github.com/stakwork/baklava) at commit
`3ac59c83972ae4f0034c443ba41ff28922cf3279`. **Never change it here:** change it
there, then copy again.

It is a copy because that repo is private: the image build and CI could not
fetch it. Once it is public, a normal dependency replaces all of this.

| Here | There | |
| --- | --- | --- |
| `go/` | `go/` | git tree `8fb43b2ef7ecdd2f146f6a347ceca66d3b5d92e8` |
| `stakwork-baklava-0.1.0.tgz` | `ts/`, after `npm ci && npm pack` | sha256 `ea034d07af150e2286dddb025eab7b869ce6995737230b49496cae7b73feceae` |

`check.sh` compares both with this table; CI runs it.

The gateway uses `go/` (a `replace` in `go.mod`). The package is for
`auth/baklava`'s tests, and is the one strut and Stadeum have.

Its own tests need the samples in its repo, so run them there.
