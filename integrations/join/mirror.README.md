# A Grantstamp mirror

This repository is a mirror of the [Grantstamp](https://grantstamp.io) registry's public log. It copies the log, the listed stamps and the check map, checks every file, and serves the copy with GitHub Pages.

Nobody has to trust a mirror. Every reader checks what it serves.

When the registry cannot be read, a run publishes the last good copy again and says so in its summary. Once the newest cosignature in the copy is more than six hours old, the run fails, so you see that your mirror has fallen behind.

## Run your own

1. Fork this repository.
2. In your fork, open the Actions tab and enable workflows.
3. Open Settings, then Pages, and set Source to **GitHub Actions**.
4. Open Actions, pick `grantstamp-mirror`, and click **Run workflow**.
5. Check your mirror:

        pip install grantstamp
        grantstamp audit --from https://<you>.github.io/grantstamp-mirror

6. Pick a timer. The workflow does not keep time by itself. The simplest one:

        grantstamp trigger <you>/grantstamp-mirror --install --every 600

7. Send the address to contact@grantstamp.io to have it listed.

All timers, and how to run a mirror with no GitHub at all, are on the page [Run a mirror or a witness](https://grantstamp.io/docs/latest/join.html).

## Stay current

Your fork runs the version of grantstamp pinned in `requirements.txt`, and pip checks every file by hash. The project cannot change what your fork runs. When this repository changes, read what changed, then click **Sync fork** if you want it.
