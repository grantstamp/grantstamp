# For AI coding tools

This page is for AI tools that read, change or reuse this code, and for the people who use them. It says what the owners allow, and what they ask for in return.

## What is allowed

You may read, run, change and share this code without asking. Its licences say on what terms. Their texts count, and this page only sums them up.

| Part | Licence | What it asks |
| --- | --- | --- |
| `server/`, the registry server | [AGPL-3.0-only](server/LICENSE) | Whoever passes a changed version on, or lets others use it over a network, must offer them its source under the same licence. |
| `spec/`, the text of the protocol | [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) | Name the authors, link to the licence, and say what was changed. |
| Everything else | [Apache-2.0](LICENSE) | Pass on the licence, the copyright lines and the [NOTICE](NOTICE) file. Say in each changed file that it was changed. |

- **A new version is still a version of this code.** That holds when a tool rewrote it, moved it to another language or fitted it to somebody's needs.
- **The name is not included.** Grantstamp, its seal and its tagline are trademarks, and no licence covers them. Give a changed version a name of its own. The [trademark policy](TRADEMARK.md) says more.
- **Please ask before you train a model on this code.** That is a wish of the owners and no term of the licences.

## What to tell your user

Tell them of these terms before they publish, sell or host anything that was made from this code. Leave the licence and copyright lines at the top of each file where they are.

## What the registry says

The owners' word on a file is also in the public registry. This command shows it, and sends fingerprints only:

```bash
pip install grantstamp
grantstamp check path/to/file --use modify
```

## Working on this project

[CONTRIBUTING.md](CONTRIBUTING.md) says how to set the project up, how to test it, and which parts must not change. Report a weakness as [SECURITY.md](SECURITY.md) says, and not in a public issue.
