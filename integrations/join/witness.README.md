# A Grantstamp witness

This repository holds a witness for the [Grantstamp](https://grantstamp.io) registry's public log. A witness cosigns the log, and only when it extends the log it cosigned before. If the registry ever showed a different history, the job fails in public instead of cosigning.

This repository is also the project's own second witness. A fork copies none of that: it starts with no key and no history.

## Run your own

1. Fork this repository.
2. In your fork, open the Actions tab and enable workflows.
3. On your own computer, make the key. The name is your fork's address.

        pip install grantstamp
        grantstamp witness keygen github.com/<you>/grantstamp-witness --out witness.key

    It prints one line that starts with that name. The line is public. Keep it.
4. In your fork, open Settings, then Secrets and variables, then Actions. Add a secret named `GRANTSTAMP_WITNESS_KEY` with the contents of `witness.key`. Then delete the file.
5. Open Actions, pick `grantstamp-witness`, and click **Run workflow**. It should end with "cosigned ... entries".
6. Pick a timer. The workflow does not keep time by itself. The simplest one:

        grantstamp trigger <you>/grantstamp-witness --install

7. Send the public line from step 3 to contact@grantstamp.io to have it listed.

All timers, and how to run a witness with no GitHub at all, are on the page [Run a mirror or a witness](https://grantstamp.io/docs/latest/join.html).

## Two rules

- Do not run a mirror from the same account. A witness that is also a host could hide its own host's misbehaviour.
- Never delete the `witness-state` branch. It is the witness's memory of what it signed.

## Stay current

Your fork runs the version of grantstamp pinned in `requirements.txt`, and pip checks every file by hash. The project cannot change what your fork runs. When this repository changes, read what changed, then click **Sync fork** if you want it.
