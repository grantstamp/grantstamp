# Register your first stamp

This takes about ten minutes. Everything runs on your machine except the last step of each command, which sends hashes to the registry.

## 1. Install the client

```bash
pip install grantstamp        # or: pipx install grantstamp
```

Python 3.10 or newer. On Ubuntu and Debian, use `pipx` or a virtual environment.

## 2. Create your key and your owner account

```bash
grantstamp keygen
grantstamp owner create --name "Starfall Studio" --url https://starfall.example \
    --public-contact legal@starfall.example
```

`owner create` shows the registry's [Terms](TERMS.md) and asks you to accept them. Pass `--accept-terms` to accept without being asked. You cannot stamp until you have accepted them. Read them later, or accept a new version, with `grantstamp owner terms`.

The name is yours to choose. Stamps show it as "name chosen by the account", because the registry does not check it.

`keygen` writes `~/.grantstamp/owner.key`. That key is how the registry knows you: it signs every stamp and every change. **Back it up somewhere off this machine.** If you lose it, see "Lost your key?" below.

The public contact is an email address or an https link. It is shown on every stamp you register, so that anyone, including the registry, can reach you. Change it with `grantstamp owner contact`.

## 3. Put yourself on record

A registry cannot prove who owns a file. It can make sure every claim has a reachable party behind it who answers for it. You cannot stamp until you are on record.

```bash
grantstamp owner sign-in
```

The command prints a LinkedIn link. Sign in once, accept the Terms and confirm on the page that the owner account is yours. After that your key is all you need. You never sign in again.

Your stamps then say "A LinkedIn sign-in stands behind this account. Identity not checked", because that is what a sign-in establishes. LinkedIn does not verify who you are. Your name from LinkedIn is kept for the registry operator and is not published.

Two stronger levels exist:

- **Checked by the registry.** If you have no LinkedIn account, or want a stronger label, write to contact@grantstamp.io and say who you are and how to reach you. A person checks and records it, and your stamps show the name they checked.
- **Publisher proven.** If your organisation has a code-signing certificate, run `grantstamp owner publisher`, sign the challenge it writes with that certificate, and send it back with `grantstamp owner publisher --signed FILE`. The command prints the exact signing commands. This is the strongest level and the only one that identifies an organisation: your stamps show the organisation named in the certificate. It also records the certificate's key, so that files you signed with it make agents follow your deny (see [Signed executables](#signed-executables-and-what-makes-agents-refuse)).

One LinkedIn member can stand behind one owner account.

## 4. Verify a domain

```bash
grantstamp owner domain starfall.example
```

The command prints a DNS TXT record for `_grantstamp.starfall.example` and, as an alternative, a small file to serve at `https://starfall.example/.well-known/grantstamp-verify.txt`. Add either one, then:

```bash
grantstamp owner verify starfall.example
```

The record contains your key's id, so anyone can later confirm from DNS alone that your domain vouches for your key. A verified domain is shown on your stamps and raises your fair-use limits. An account can verify up to 100.

The registry also records when the domain was registered and shows it. A domain registered less than 90 days ago is shown as a new domain and does not count as verified until it is older. Names handed out by hosting and free-subdomain services, such as `github.io`, are not accepted.

## 5. Register a build

```bash
grantstamp register ./build --title "Starfall Courier" --version 0.9.4 \
    --preset standard --contact legal@starfall.example --manifest
```

`--preset standard` picks one of four ready-made policies. Step 6 explains them, and you can change yours at any time.

What happens:

1. Every file in `./build` is fingerprinted locally. Common third-party runtimes are skipped.
2. You are asked about files that may not be yours (see "Which files are yours" below). Nothing about the project is sent before you have answered.
3. The registry is asked whether anyone has stamped this content already (see "First come, first served" below). Nothing is stored at this step.
4. You sign a claim: the title, version, policy and the list of file hashes.
5. The registry stores the fingerprints, your policy and your signed claim, adds an entry to the public log, and returns a receipt.

The command prints the stamp id and its public page, and saves the registry's receipt in `~/.grantstamp/receipts/`.

Add `--unlisted` to keep the stamp out of search, for example before a release. An unlisted stamp still matches checks and still has a page for anyone with the link.

From version 0.4, the public log names an unlisted stamp by a hash of its id, so the log cannot be used to find it. Mirrors do not copy unlisted stamps. The check map, where the registry publishes one, holds each unlisted stamp under an alias that changes with the map's key. Its owner, policy and date are sealed, and open only for someone who holds the file.

Change it later with `grantstamp list <stamp>` and `grantstamp unlist <stamp>`.

### Which files are yours

You sign a claim over every file of a stamp. But most projects also ship files that others made, such as fonts, libraries and parts of an engine. Claimed by mistake, such a file makes agents ask about it wherever it turns up. It also refuses the next project that ships it.

So from release 0.7.9, `register` first asks you about the files that may not be yours. It does this on your machine. These things point at a file:

- **It names someone else**, in a copyright line, in the details of a Windows program, or in a font. So does a picture, a sound or a 3D model that says who made it. So does a script whose first comment gives an author and a licence. A text that names nobody, but says which project it is part of, counts as that project's.
- **It says that its notice stands in another file**, such as "See Copyright Notice in lua.h", and that file names someone else.
- **It carries a signature with someone else's name that does not count**, such as one made with SHA-1.
- **It has the name of a part that an engine or a tool puts into many projects**, such as Chromium's `chrome_100_percent.pak`.
- **It is called as pictures or sounds from a well-known site are**, such as `hero-unsplash.jpg`. So is one in a folder called `kenney`.
- **It is a font whose maker cannot be read**, such as a WOFF 2 file. Few projects draw their own.
- **The licence nearest to it names someone else**, such as the `LICENSE` or the README in the folder of a library that you copied. A licence that names nobody counts too, when it lies in a folder of the project and is another one than the project's own. At the top of the project, only the project's own licence counts, as `LICENSE`, and not one called `LICENSE-PLUGINS`. When the licences there name others beside you, you are told so before anything is signed.
- **It is part of an add-on of a game engine**, whose settings name its maker. Such files are Godot's `plugin.cfg`, Unreal's `.uplugin` and the `package.json` of a Unity package.
- **It lies in a folder for other people's code**, such as `third_party`, Godot's `addons` or Unity's `Assets/Plugins`. A folder with a version in its name is one too, such as `zlib-1.2.11`. So is a package, such as a `.whl` or `.jar` file.

First you say which of the names in the files are you or your team. Your choice is shown again before it counts. A file that names no other copyright holder needs no question then. A longer name that holds yours is another name, such as that of two people in one line. Each question that is left is about a folder, or about files with one reason. There are three answers:

| Answer | What happens |
| --- | --- |
| mine | The files are registered as yours. It is also the answer for files whose owner you act for. |
| not mine | The files carry no claim. The stamp lists them as shipped and not claimed. |
| not sure | The files are left out for now, and you are asked again at the next release. |

Say "not mine" also for a file that somebody else wrote and you changed. Your changes are yours, but the file is not yours alone, and a claim on it would match the original too.

You can show the files behind a question, open it to answer piece by piece, or go back to the question before. Going back from the first piece closes the question again. A question about a folder says how many of its files nothing points at. They may be yours, so open it to answer about them by themselves. When you say "mine" for a folder in which a few files name somebody else, those are asked about next. One key leaves out all that is left. No key keeps all that is left, since a wrong "mine" harms others. Files that name more than three people cannot be kept in one go, so open such a question first. A licence counts as one there, whoever it names. The question gives its path, so you can look into it.

What a tool made from a file goes with that file, and gets no question. Such are Unity's `.meta` files, Godot's `.import` files, source maps and lists of checksums.

Your answers can lead to more questions:

- When two or more files of a library are not yours, you are asked about the rest of its folder, unless its name is an everyday word such as `src`. One file is enough when it stands for the whole folder, such as `oauthlib/__init__.py` or `tinyxml2/tinyxml2.cpp`.
- When most of the libraries in a folder such as `lib` or `plugins` hold something that is not yours, you are asked about the rest of that folder. In a folder called `packages` or `modules`, only those count that are not yours at all, since your own parts often lie there. For any other folder it takes five such parts, and four fifths of what is in it.
- A file with the same bytes as one that you said is not yours is left out too, and named. When you said so of a whole folder, you are asked about such copies elsewhere, since a file of your own can lie in that folder. You are asked again too when you kept one of two equal files by itself, and gave up the other.

**Files that your build puts together.** An `app.js` that a bundler made holds your code and the libraries that it uses. You built that file, so it is yours to register. But a check of such a library can then lead to your stamp. So where your bundler can, let it write the libraries into a file of their own, often called `vendor.js`, and say "not mine" for that one. That holds for its next build too, also when the name holds a hash that changes, as `vendor-3f2a1b.js` does. You are asked where more than one new file can be that build, as when all pieces are called `index-` and a hash, or where the old one is still there. So give the file with the libraries a name of its own. Or register your sources in place of the build.

**Before anything is signed**, `register` says how many files it will register as yours. It says how many of them name you, how many you said are yours, and in how many no copyright holder was found. Those that name somebody else without a question are listed with that name, such as a source map. It says in which folders most of the files without a holder lie. It lists the files that say that something in them comes from elsewhere, as "copied from https://..." does. It reads the first 8 KiB of a text for that. It counts the pictures, sounds, videos and models among them, and names archives that it cannot open. It points to your project's own credits, such as `CREDITS.md`. It names the authors that files give with no word of a licence. Then it asks once more.

This is the one place that shows files in which no copyright holder was found, so take a moment for it:

- Type `s` to see the files, 40 lines at a time. Those that say that something in them comes from elsewhere come first, each with that line. Those that give an author come next, each with that name. `s art` shows those in the folder `art`, and `s *.png` those that are called so.
- Type the name of a file or a folder that is not yours, or a pattern such as `*.png`, and it is left out. A name alone counts in every folder, and `/index.html` is only the one at the top. The name of an author leaves out the files that give it. For more than one, put commas between them. You are told which files went, or how many in which folders. That is kept like any other answer. A folder goes with all that is in it, also with what you kept there before, and with what comes there later. What a tool made from a file, such as a source map, goes with that file. Only `--exclude` leaves it out by itself. When it lay alone once and you were asked about it, what you said then counts for it.
- Type `b` to take back the last thing that you left out.

An answer here can settle a file that waited with others, such as a copy of one that you were not sure about. The registry was not asked about that file, so the page names it, and says how to register it too.

At a later release, it lists the files that are new since you last looked and in which no copyright holder was found. A library that somebody put among your own files is found there. It lists new copies of files that you kept as well.

**Your answers** are kept beside the folder, in `build.grantstamp-answers.json`. When the folder is a checkout, they are in it, in `.grantstamp-answers.json`. When you put the folder under version control later, the file beside it goes on counting, and `register` tells you where to move it. So the next release asks only about what is new:

- "Mine" holds for the files that you gave it for, while nothing new points at them. When a later version names somebody new, you are asked about it, also when you said "not mine" of all else with that name. A file that named you too has to go on naming you. It covers no file that comes later. A new file in a folder that you kept is asked about when something points at it. Any other new file is named before you sign. So is a new copy of a file that you kept, and it is taken for yours while its bytes stay the same.
- "Not mine" holds for its files, whatever their next version says. Given for a folder, a name or an engine, it holds for new files there too, and for copies of what you said it of one by one. A single file that you keep in such a folder does not end that. A folder in it that you keep whole does, as long as a file of it is there. A file that moves over one of yours stays left out too. One of yours that moves to the place of such a file is asked about. `register` tells you how many it leaves out without a question, and names the first of them. It does so at each run, until a release is registered. After that, each release still says how many files you were never asked about.
- Two kinds of new files in a refused folder can well be yours, so you are asked about them (0.7.10). One is a new folder beside the libraries of others, such as an add-on of your own among theirs. That is asked once. The other is a file that names you and nobody else.
- "Not sure", or no answer, leaves a file out until you say whose it is, also when nothing points at it any more. Its exact copies wait with it, and so does the rest of a library's folder. A copy that you had registered before stays registered as long as you have not answered. Once you say "not sure", you are asked about that one too.
- An answer goes with what a file held when you gave it, and not only with its place (0.7.10). The same file keeps its answer under another name and in another folder. What comes to its old place counts as its next version, as long as you have said nothing else of it. So when a file of yours takes the place of a refused one, the refused one stays left out wherever it lies. And a file of yours that would drop out in that way is asked about. So is a file that only went out with a folder, once it lies elsewhere, since you were never asked about it.
- When you say later that a name is yours, that settles the files that were asked about for that name alone. What you say of files after that, or in the same edit, counts over the name. When you kept one file that was asked about for a name, and gave up another, a new file with that name is asked about.
- A file that you registered before, and that now lies in a folder that is not yours, is asked about. It did not come with the others there.
- What you last said of a file counts. Before the last question, `register` compares what it would register with your answers from before, file by file and by what each one holds (0.7.10). Where your answers together come to something else for a file, you are asked about it.

Each question is one entry in that file, and the entry says which files it is about. To change an answer, change it there, and run the command again. It counts for what lies at those paths now. What you said before goes on for a file that lay there and lies elsewhere now, and the file calls that one "an earlier" one. When only a part of an answer was wrong, write "open" there, and you are asked about its files in smaller pieces. Each piece is an entry of its own then. An entry that is called "not in this version" holds answers about files that may come back. When an entry speaks of files that are not in this version beside others, a new answer there does not count for those. Leave the rest of the file as it was written. A file in which no copyright holder was found has no entry of its own once you said yes to the rest. To leave such a file out later, run `grantstamp report ./build --settle` and type its name at the end, or use `--exclude`. An earlier stamp keeps its claim on what you now say is not yours. `register` names such stamps, and withdrawing one takes it back as a whole. Where the registry has [letting go of a file](#letting-go-of-a-file) turned on, `register` asks at its end whether they let go of the same files too. It asks so only when the list of such a stamp's files is on this computer, so that you see the path that the file has there. Of a file that it left out without asking you, it only says that an earlier stamp claims it, since that file can be your own. What else an earlier release of the project had at the same path can be your own, so you are asked about that apart.

Answer on the same system as your build job, where you can. On Windows, git often gives text files other line ends than on Linux. The files are known by their places then, and not by what they hold. So a refused file that moved is taken for a new one. `register` names new files before it signs.

Keep that file with your project. In a checkout, git may pass over it, as with a rule such as `.*` in your `.gitignore`. `register` tells you so. The file holds the names of your files, so keep it as private as the project. It says whose answers it holds, by the owner's key, so in a copy of your project they do not count for someone else. When the name of your build folder changes with each version, give the file a name of its own with `--answers`.

**Left out without a question.** Some files are left out by their name, such as `SDL2.dll` and other well-known parts. If you made one yourself, say so when you are shown them. You are not asked again when such a part moves to another folder. When it is another file at a later release, you are, and a build job stops at that question. When you leave such a part out after all, that counts from then on, also when it names you. A part that is not yours is left out by its name, whatever it holds later. The bytes that you spoke of are left out under any other name too (0.7.10). Files signed with a key you have not proven are left out too. The command lists both. It also passes over folders that tools fill and can fill again, such as `.gradle` and Unity's `Library`, and names them. With `--no-default-excludes`, it reads all of these. It never reads `node_modules`, and says so.

What you leave out with `--exclude` is remembered with your answers, and what a tool made from such a file is left out with it. At a release without that option, you are asked about those files before they are registered. That is so too when you had said before that they are yours, and once more each time that you left them out again. Files that name you and nobody else need no question. Once all that such an option left out is yours, it is forgotten.

**Room.** An account holds only so much, and one with a verified domain holds more. When a project is too large for yours, `register` says so before its first question. It says so again at the last question, and which folders take most of the room. There you can leave out what is not yours. To leave out files of your own for now, use `--exclude`, since what you type there is kept as not yours. When what is yours does not fit, nothing is registered. You are also told when it fits this time, and another release of the same size would not. A build job says that too. A stamp that you withdraw claims its files no longer. It gives its room back, but for the files that it let go of.

**Someone was first.** Next the registry is asked whether someone registered one of your files before you. It gets each file's digest, size and type, with its marker and its signer, your title and your policy, and no fingerprints. An earlier stamp stands, so those files are left out, and the rest registers. You are asked whether they are yours all the same. If not, that is an answer as any other. If so, open a case about that stamp. The registry's signed refusal is kept for it, in `~/.grantstamp/refusals/`. Then the whole registration is tried once, without a signed claim and with nothing stored. That also finds a changed copy that carries an earlier stamp's marker. In a build job, a registration with such a file is refused as a whole, unless you add `--leave-out-open`.

**Others say it is not theirs.** This part and the next one are for a registry that has [letting go of a file](#letting-go-of-a-file) turned on. It also says which of your files other owners ship and say are not theirs (0.7.10). You are asked about those before you sign, as about any other, also when you kept their folder before. A file that names you and nobody else gets no such question. If you made such a file, keep it. Many projects ship what one made, and their lists take nothing from you. Your answer "mine" is kept with your other answers, and on your machine in `~/.grantstamp/mine.json`. The registry does not get it. In a build job, such files are registered, and named in the output.

**What you said of another stamp.** A file that one of your stamps let go of is not claimed again without a word from you. That is so too when another stamp of yours still claims it. At a terminal, you are asked about it. A build job leaves it out and names it. It also writes "not mine" for it into your answers file, even where that said "mine" before. If the file is yours after all, write "mine" there. A file that another stamp of yours only lists as not yours is left out at each release too, until you answer about it at a terminal. Not so when your answers file says that it is yours. An archive that you let go of stays out with all that is in it. No answer is kept for an archive, nor for what a tool made from a file, such as a source map. So each release names these again, or asks you at a terminal.

**Build jobs and AI agents.** Where nobody can be asked, `register` stops at an open question. It sends nothing about the project, writes the open questions into the answers file, and exits with code 3. Answer them there, or run `grantstamp report ./build --settle` at a terminal. Answer about the names first and run the command again, since that settles the files that name nobody else but you. An AI agent has to put the questions to you, and not answer them alone.

When no question is left, a build job has one more. It lists the files in which no copyright holder was found, since nobody has looked through them yet. It is asked once, and again only for new folders. An answer about single files is no look at the folder that they lie in. Copies of what is registered anyway are not asked about, and named. When you saw new files at the last question of a terminal and did not say yes, a build job asks about those too, wherever they lie by then. That is so too when you closed the window. "Mine" there registers them, and "open" gives them in smaller pieces. `grantstamp report ./build --settle` shows you the same files at its end, so after it a build job asks nothing. To register without that look, add `--yes`.

New files in a folder that you have looked through are registered, and a build job names them in its output. A folder of which you registered nothing does not count as looked through. Nor does one in which a file waited for your answer then, and still does. So look at that output now and then, or run `grantstamp report ./build --settle` before a release. We played real releases of 118 open-source projects through it. About every second one would have stopped a build job once, mostly for a new folder. `register --dry-run` in a build job stops where the registration would.

With `--leave-out-open`, files without an answer are left out and listed, so that a release is not held up. New folders of such files are left out too. It does not count before somebody has looked through the project once. Where a job has a terminal and nobody at it, add `--batch`, or set the variable `CI` as build services do. When you send the output to a file or another program, nothing is asked either.

**What the stamp says.** The report stays with you, in `~/.grantstamp/reports/`. Your signed claim holds the SHA-256 of that file, how many questions you answered, and how many stayed open. For each kind of question, it holds how many you answered with "mine". It also holds how many names in the files you said are yours, besides that of your account. In a case you can show the report, and anyone can check that it is the one you answered. Beside it lies the list of the files that you registered, with their numbers and paths. The registry knows a file only by its number in that list, such as "#3".

The stamp lists the files that you said are not yours, by their SHA-256 alone. It leaves out files under 1 KiB and those that you are not sure about. From 0.7.10, the list also leaves out what you were not asked about. That is a file that others signed, and one that came to a folder which is not yours after you had said so. So is one that lies where a refused file lay and holds something else, such as its next version. Files left out by their name or with `--exclude` are not in it either. Nothing is matched with the list, and the stamp's page shows how many files it has. Where the registry has [letting go of a file](#letting-go-of-a-file) turned on, the owner of another stamp that claims such a file is asked whether it is theirs (0.7.10). They learn how many owners list it, and not who. What the registry tells of such lists changes once a week, for all of them together. The log is public and gives the time of each registration, so an answer at once would tell whose list it is. In a week with few registrations, somebody can still guess. With `--no-shipped-list` the stamp lists none. It lists none either when there are more than 2,000.

`grantstamp report ./build` shows the report at any time, and sends nothing. The report helps an owner who wants to get it right. It does not stop one who lies. It cannot tell you of a file that says nothing of its maker, lies among your own and was never registered. A picture or a sound that you took from elsewhere is often such a file. So look through the list before you sign.

### Letting go of a file

**Not turned on yet.** Release 0.7.10 holds what this section describes, and a registry has it off until its operator turns it on. The public registry has it off, since a last check of all its cases is still to come. Until then, `grantstamp withdraw` takes a stamp back as a whole.

A stamp can claim a file that is not yours after all. You need not withdraw the whole stamp for it:

```bash
grantstamp disclaim                                  # files that you claim, and that others say are not theirs
grantstamp disclaim src/util.py                      # let go of a file, in all of your stamps
grantstamp disclaim src/util.py --title "My Game"    # where several of your projects have such a path
grantstamp disclaim assets/fonts --stamp stamp_...   # of a folder, in one stamp
```

Without a name, the command asks you about the files that you claim, and that other owners ship and say are not theirs. If you made such a file, there is nothing to do. Your stamp keeps it when you never answer, and however many owners list it. Only your own signature takes a file out of your stamp. An alert tells you of new ones, once a week at most, and once for each file. At a terminal, `register` tells you at its end when there are some that you have not answered.

Name a file or a folder by its whole path, as you registered it, and it is that one alone. A part of a path, such as `util.py`, does too while only one thing is called so. When several are and they differ, nothing is signed, and the command names them. So it does when a path names different files in two of your projects, also where one of them let go of its file there. Add `--title` to say which. A pattern such as `*.png` takes all that fit.

What you name goes byte for byte. A path means the file as the newest stamp with that path has it, in each of your stamps that holds the same bytes. An earlier release can have something else there: an older version, or a file of your own that was there before. You are asked about that apart, and Enter leaves it. A script only hears of it, unless you add `--older`. Before you sign, the command shows what each stamp lets go of, with the copies of each file. An archive goes with the last of its files.

When you say that a file is not yours, you sign that, and this happens to your stamps that claim it:

- The file matches nothing any more and refuses nobody. The other files stay as they were, with their place in line.
- The registry deletes its fingerprints, and their room is yours again. It keeps the file's SHA-256, in the list of what you ship and do not claim. So others who claim that file are asked about it as well.
- It is for good in that stamp. Your next releases leave the file out too, and name it, also after you withdraw the stamp. At a terminal you are asked, and can take it back in a new stamp, with a later date. Your answers file keeps that. A release whose answers file knows nothing of it leaves the file out again. So does each release for an archive or what a tool made, since those have no answers.
- Your signed statement is public, in the stamp's proof and as a digest in the log. It says how many files it covers, and not which. Your copy names them, in `~/.grantstamp/disclaimed/`. But whoever checked a file before that and checks it again sees that it matches no more.
- The stamp's page shows how many files the stamp no longer claims.

A stamp cannot let go of its last file. Withdraw it in that case. What you take out of a stamp while an arbiter acts on a case about it, you cannot register again unless the case ends in your favour (see the [case policy](DISPUTES.md)). Your next release leaves those files out and names them, and the rest registers.

After you withdraw a stamp, the registry still holds which files it had let go of, for your later stamps. They go on counting toward your room, as files do. It forgets the random number of your statement, so that nobody can test a guess with it. Your own copy keeps it. A client from before 0.7.10 knows nothing of your statements. So the registry refuses its upload of such a file, and says why. Update it. Another limit: when you once put the stamp's marker into such a file, a check that a client makes on its own machine can still find it.

Files are named by the paths that you registered them with, which only the computer that did so knows. On another one, add `--path` with the project's folder, or name a file on its disk. Where the command knows no path of a file, it does not ask you about it, and says so. Nobody can tell from a SHA-256 whose file it is. When you answer one by one and stop, what you said is yours is kept. In a script, add `--yes`. The `--yes` of `register` is about the registration alone, and signs nothing away.

### First come, first served

If another owner stamped the same content first, your registration is refused before anything is stored. You are shown their stamps, how to reach them, and which of your files matched. Through release 0.7.6, the registry never held two stamps that disagree over similar content.

From release 0.7.7, only a copy refuses: a file that is one of their files byte for byte, of 1 KiB or more. Unrelated projects share generated files, notebook structure and stock text, so files that are only similar do not refuse. Nor does a near copy: a file with a line added or its names changed, an excerpt, a copy padded with new text, a program built again, or an image encoded again or resized. Rules that refused near copies let a file registered later get its first owner's own file refused. So they wait for a rule that reads both files the same way whichever is new. Stamps found high with no copy are listed under `overlaps`, and their owners are told. Checks find both stamps, and a case decides which one stands. A file of any size that carries their stamp's marker still refuses when anything else matches. The refusal names it apart, as a file that carries its marker.

So someone can stamp a version of your files that you have not stamped yet, such as a build of your next version. It is listed against your earlier stamp, and you are told. When you register that version, you are refused over their copies. Open a case about their stamp, since yours came first. A rule that spares an earlier owner's versions is planned. The refusal names your copies first. They are often files neither of you wrote, such as a vendored library or a public data set. From release 0.7.9, `register` leaves them out and registers the rest, when it can ask you. Otherwise leave them out with `--exclude` and register again.

From release 0.7.5, one layer does not refuse on its own: prose, which finds a text whatever its line breaks and case. Texts that many files carry match through it too. So a registration whose text matches another owner's stamp only through prose is stored. The answer lists those stamps under `overlaps`. The client shows them and asks before it registers, at a terminal. Without one, as in a script, it registers and says so. Each of their owners is told once for each such stamp of theirs. If such a stamp copies your text, open a case.

The refusal is signed by the registry. It names you, the earlier stamps it cites and why, and a digest of the files you sent. The client saves it in `~/.grantstamp/refusals/`. You can show it in a case, or to another registry.

If those files are someone else's, such as a library or runtime you ship, leave them out with `--exclude` and register again. Otherwise talk to the other owner, or open a case with the registry and show your proof.

Several owners can stamp the same content when all of them say so and all use the same policy:

```bash
grantstamp register ./build --title "Joint Game" --shared
```

A stamp is exclusive unless you pass `--shared`. Co-owners change their policy together: `grantstamp policy` on a shared stamp proposes the change, and it takes effect when every co-owner has asked for the same policy. More in [Who can stamp, and conflicts](accountability.md).

### Signed executables, and what makes agents refuse

Your stamp makes an agent refuse a use only when something ties the file it checks to you. That is origin:

- **Your signature.** If you sign your `.exe` and `.dll` files with a code-signing certificate, prove that you control its key with `grantstamp owner publisher` before you register. A file an agent checks that carries your signature, made with that key, shows origin. `grantstamp owner keys` lists the keys you proved.
- **An arbiter's confirmation.** For files you cannot sign, such as text, pictures and source code, write to the registry operator with your evidence. An arbiter can confirm that exact files of your stamp come from you. Byte-for-byte copies of them then show origin.

Without origin, a match makes agents ask the user instead of refusing. An allow still allows.

When you register, your copy of grantstamp reads every signature, offline. A file signed with a key you have not proven, such as a runtime you ship, carries no claim: it matches nothing and blocks no one. From release 0.7.9, it is left out, and listed as shipped and not claimed. Before, it was listed as a third-party file. Some files were signed twice, with a newer signature inside an old one. From release 0.7.9, the newer one is read too. `register` tells you of all such files before anything is stored. If the key is yours, prove it and register the files again.

A key that another account also proved shows origin for neither account. You are told if that happens. Write to the operator.

If someone stamped your signed files before you, prove your key and register them anyway. They become signed-only files: they count for copies signed with your key, and for those your stamp decides. Copies you did not sign follow the earlier stamp until a case is decided. Open one, and once the earlier stamp is suspended, register the files again.

### Your own fingerprint procedure

The built-in fingerprints treat every file alike. For text and structured data you can add a procedure of your own that says what identifies your content, for example the spoken lines of a script:

```bash
grantstamp recipe list                      # the standard procedures
grantstamp recipe show lines > mine.json    # start from one and edit it
grantstamp recipe test mine.json FILE       # see what it would fingerprint
grantstamp register ./script --title "Courier script" --recipe mine.json
```

A procedure is a short list of fixed steps, not code, so agents can run it safely. It is published with your stamp. See the [attestation protocol](../spec/attestation.md).

## 6. Choose what you allow

A policy sets allow, ask or deny for each use.

| Preset | analyze | decompile | modify | extract | port | redistribute | train | Accepted purposes |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `all-rights-reserved` | ask | deny | deny | deny | deny | deny | deny | none |
| `standard` | allow | deny | deny | deny | deny | deny | deny | interoperability, security research |
| `modding-friendly` | allow | ask | allow | ask | deny | deny | deny | those two, plus preservation and accessibility |
| `open` | allow | allow | allow | allow | allow | allow | ask | all six |

An accepted purpose lets a caller through when the caller declares it, but only for reading and decompiling, and for changes that serve accessibility. No purpose unlocks extracting, porting, redistributing or training. Those need a licence token from you. The registry does not check a declaration. It records it in the receipt, so accept a purpose only if you are content to take the caller's word.

| Purpose | Can unlock |
| --- | --- |
| `interoperability` | `analyze`, `decompile` |
| `security-research` | `analyze`, `decompile` |
| `preservation` | `analyze`, `decompile` |
| `accessibility` | `analyze`, `decompile`, `modify` |
| `education` | `analyze`, `decompile` |
| `personal-backup` | `analyze` |

The six purposes are interoperability, security research, preservation, accessibility, education and personal backup.

Change it at any time:

```bash
grantstamp policy stamp_... --preset modding-friendly --request-url https://starfall.example/mods
```

Use `--policy policy.json` for a custom policy. The fields are in the [protocol](../spec/grantstamp-protocol-v0.2.md).

## 7. Let your partners through

```bash
grantstamp token issue --stamp stamp_... --to "PortCo" --uses port,modify --days 90
```

Send the token to your partner. Their agent presents it with the check and gets *allow (licensed)* instead of *deny*. Revoke it with `grantstamp token revoke <jti>`.

## 8. Hear about matches

```bash
grantstamp owner webhook https://hooks.slack.com/services/... --format slack
grantstamp alerts
```

The registry keeps your alerts for 12 months. `grantstamp alerts` lists the newest 100 of each kind at any time, and says how many more there are. A webhook, if you set one, also receives each alert as it happens. The registry sends no email.

You are alerted when:

- a check matches your stamp at high or exact
- one caller keeps probing near-misses
- another owner registers as a co-owner of your shared content, or proposes a new shared policy
- another owner registers text that matches your stamp at high through the prose layer alone (0.7.5)
- another owner registers files that match your stamp at high, none of them a copy of your files (0.7.7)
- other owners ship files that you claim, and say that they are not theirs: once a week at most, where the registry has [letting go of a file](#letting-go-of-a-file) turned on
- a case about one of your stamps is opened, noticed, lapses or is decided

If you set a webhook, every alert also goes there: alerts about checks usually within seconds, the others the next time the registry handles an API request, usually within half an hour. The notice of a case, and what else was decided about your stamps or keys, goes before all others. When your address fails twice in a row, the registry waits ten minutes before it sends it more. An alert that could not be sent within two days is not sent any more, and stays in the list (0.7.8). One check, or one registration by someone else, alerts you about at most 100 of your stamps. You hear again of a caller that goes on checking a stamp after four hours, or at once when the decision changes (0.7.8). `grantstamp alerts` counts every check. Callers appear under an id that is different for each owner and changes every day.

## 9. Share and embed

- **Link and QR code.** Every stamp has a page at `https://grantstamp.io/s/<id>`, with a QR code. `grantstamp qr stamp_... --out stamp.png` saves the code for a box, a store page or a slide. The page opens in any browser at once. Link previews and tools that run no script see it within half an hour of registering, when the website next copies the registry. An unlisted stamp's page opens in a browser only.
- **Badge.** `https://registry.grantstamp.io/s/<id>/badge.svg` is a small image for a README. Link it to the stamp's page.
- **Notice in the build.** `grantstamp marker stamp_... --lang cpp` prints a snippet that compiles a short notice into your next build. Agents that read the file see it and check first.
- **Signed manifest.** `--manifest` writes `grantstamp.json` into the build folder for you to ship with it.

## If someone opens a case

A case alone asks nothing of you. If an arbiter finds that it has merit, the arbiter emails you a notice with a date:

```bash
grantstamp case <case>                                   # the claim and the proof offered
grantstamp respond <case> --statement "..." --evidence https://...
```

While the notice is open your stamp shows "Under review" and agents ask their users instead of refusing. If the date passes without an answer, the stamp is suspended.

Each notice and decision is signed by an arbiter, and the case shows the signed statement. If you disagree with a decision, you can appeal once, within 30 days:

```bash
grantstamp appeal <case> --statement "..." --evidence https://...
```

The decision stays in effect until the appeal is decided. When a case is right about some files only, say so in your answer. Where the registry has [letting go of a file](#letting-go-of-a-file) turned on, you can also take those out of the stamp yourself. See the [case policy](DISPUTES.md).

## Take your stamps elsewhere

Your stamps are not locked in. Another registry can take them, with proof of when they were first logged here.

```bash
grantstamp owner export --out my-stamps.json                    # every stamp and its proofs, in one file
grantstamp owner attestation                                    # what this registry checked about you, signed
grantstamp --registry https://other.example owner create ...    # an account there, with the same key
grantstamp --registry https://other.example owner attestation --present ~/.grantstamp/attestations/<file>.jws
grantstamp owner move --to https://other.example                # move your active stamps there
```

- **What travels.** For each upload, the log entry, its place in the log's anchored checkpoints, your signed claim and the upload exactly as you sent it. The client keeps each upload in `~/.grantstamp/bundles/` as soon as the registry accepts it. Your later changes of policy and listing travel too, as you signed them, so the stamp arrives as it is now. So does what you signed about files that are not yours. A stamp that let go of files moves only to a registry that has that turned on. One that you registered with 0.7.10 or later moves only to a registry that runs 0.7.10 or later. The list of its files on your computer is kept under its new name as well. A stamp registered before 0.6, or from another computer, can be exported but cannot move with its place in line.
- **What the other registry needs.** It must list this registry as a peer, with its keys pinned by its operator. `owner move` checks that first, and asks nothing of either registry if it does not. You need an account there with the same key. A new stamp can move once the witnesses of the log have signed for it, which can take half an hour.
- **A move ticket.** `owner move` asks this registry for a ticket that names your current key, the other registry and the stamps. It lasts an hour. This registry issues it only for stamps that are active and not in a case an arbiter is acting on. It issues none while a proven recovery of your key waits to take effect, or for 7 days after your current key cancels one, since a thief who holds your key could cancel it. So once your recovery is proven, someone who stole your key cannot move your stamps before the operator can look. A case nobody has looked at yet does not stop a move, since anyone can open one. The ticket names it, and the other registry keeps that note with the stamp.
- **Your keys.** The other registry checks your signed claims with your keys there. A stamp signed with a key you have since replaced moves only to a registry that knew that key as yours.
- **Once.** A stamp moves to a given registry once. A stamp that was moved in cannot move again with its first place in line.
- **A conflict goes to a person.** If the other registry already holds a conflicting stamp, your stamp is not moved. You get a signed refusal, and a case is opened there with your proof. An arbiter decides which stamp stands. A stamp there that the other layers find high with no copy is no conflict, nor is one that only the prose layer finds. Your stamp moves, no case is opened, and that stamp's owner is told.
- **Your identity.** The attestation lasts 90 days. The other registry shows it as attested by this one. It does not count there as proof that you are a software publisher: prove that there again.

## Fair-use limits

Registration is free. To keep one account from filling the registry, each owner has a fair-use ceiling on stored fingerprint features. A file counts as 5 features too, an image as 4 more and a stamp as 50 (0.7.8). Each file that a stamp lists as shipped and not claimed counts as 5 too (0.7.9):

| | Features | About as much as |
| --- | --- | --- |
| Before you verify a domain | 250,000 | 110 MB of executables, or 1.4 GB of art and data files |
| After you verify a domain | 2,000,000 | 880 MB of executables, or 11 GB of art and data files |

Executables carry many more features per megabyte than textures or audio, because their strings and symbols are fingerprinted too. `grantstamp register --dry-run` shows what a build would use, once its questions are answered. With `--leave-out-open`, it counts the files that need no answer. Owners who have not verified a domain also share one pool of 1,000,000 features between them, so verify early. If you need more room, write to contact@grantstamp.io.

## Lost your key?

A new key can take over your owner account once you prove it is you:

```bash
grantstamp owner recover own_...              # writes a new key and prints the ways to prove it
grantstamp owner recover --domain starfall.example   # after adding the DNS record it prints
grantstamp owner recover --status
```

You can prove it with a DNS record on a domain the account verified, by signing in with the LinkedIn account on record, or by writing to the registry operator.

Once proven, the new key takes over after 7 days and the old one stops working. In that time the account's current key is alerted and can stop it with `grantstamp owner recover --cancel <recovery>`, so a stranger who asks gains nothing while your key is in your hands. A request that nobody proves lapses after 30 days (0.7.8).

## Withdrawing

```bash
grantstamp withdraw stamp_...
```

The stamp stops matching and its fingerprints are deleted from the registry. The stamp's record and its log entries remain, because the log is append-only. To take back single files, see [Letting go of a file](#letting-go-of-a-file).
