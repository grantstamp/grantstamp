# How Grantstamp is run

Grantstamp is an open protocol, open code and a public record. This page says who decides what.

## What the project decides

- **The protocol.** How stamps, checks, the log, witnesses and mirrors work.
- **The reference code** in this repository.
- **The default trust list.** Which registries, witnesses and mirrors the client trusts out of the box. Anyone can change it on their own machine.
- **The name.** See the [trademark policy](TRADEMARK.md).

## What the project does not decide

- **Who owns what.** Owners make their own claims and sign them with their own keys.
- **What a stamp says.** Only its owner can change or withdraw it.
- **The record.** The log is public, cosigned by witnesses and copied by mirrors. Nobody can rewrite it quietly, the project included.

## When the project steps in

The registry steps into the record in two cases only.

1. **To admit an owner the automatic checks cannot.** The owner makes a case. The decision is logged.
2. **To settle a conflict that needs a person**, under the [case policy](docs/DISPUTES.md). Every decision is a public log entry with its reason. A decision can mark or suspend a stamp. It never erases history.

Today the maintainer settles these cases. That is temporary. The goal is a panel of people who do not write the code.

## How changes are made

- Anyone can propose a change by opening an issue on GitHub.
- A change to the protocol starts as a short written proposal: the problem, the change, and what it would break.
- The maintainer decides, and says why in public.
- Every release lists what changed in the [changelog](CHANGELOG.md).

## Who maintains it

Grantstamp is maintained by Souvik Das. Write to contact@grantstamp.io. To report a security problem, see [SECURITY.md](SECURITY.md).

## Handing over

The project will hand the protocol, the default trust list and the case process to an independent group once other people run parts of the network. Until then, the site says plainly which parts the project runs itself.

## Money

There are no prices. The registry runs on free hosting plans today. Donations on the website support the maintainer's studies, not the service. If the project ever needs money of its own, it will be held separately and in public.
