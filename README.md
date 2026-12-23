# nijop

nijop is a Python tool that checks PEM certificate files for certificates signed with SHA-1 or MD5 and prints a short report you can diff in CI.

This is a certificate checker that flags certificates signed with the weak SHA-1 or MD5 algorithms in the files you pass to it.

Decodes each certificate in a PEM file and reports those signed with SHA-1, MD5 or another broken hash, naming the subject CN.

## Install

Clone `https://github.com/gomyx/nijop` and run the tool from that folder. It needs Python 3.10 or newer and nothing else: the whole tool is `main.py`.

## Usage

```sh
python3 main.py sample.pem
```

Pass several files at once, or `-` to read standard input. To call it from your own code, import `check` from `main.py`: `check(text)` returns a list of `(line, message)` pairs.

Audit your certificate files from the command line, and it reports each weak signature and exits with status 1.

## What it checks

It looks for outdated signature hashes so you can detect SHA-1 and MD5 signed certificates during a security check, before they cause trust problems.

- A certificate whose signature algorithm uses MD5, MD4, MD2 or SHA-1, with RSA, DSA or ECDSA.
- A certificate whose inner and outer signature algorithms differ, which X.509 does not allow.
- A certificate block that is not valid base64 or DER.

## Options

| Option | Effect |
|---|---|
| `--json` | print one JSON object per finding |
| `--quiet` | print nothing; only set the exit status |
| `--max N` | stop after N findings |

## Example

Running it on the `sample.pem` file in this repository prints:

- `sample.pem:19: certificate legacy.example.com is signed with SHA-1 with RSA`
- `sample.pem:37: certificate old.example.com is signed with MD5 with RSA`

## Exit status

`0` when nothing is found, `1` when there are findings, `2` when a file cannot be read.

## Use in CI

Run `python3 main.py <files>` as a build step. The job fails when nijop finds certificates signed with SHA-1 or MD5 in your PEM certificate files, and the log shows each file and line. Add `--json` if another tool reads the output.

## Design

- Findings are sorted by line, so two runs over the same input print the same report.
- Findings go to standard output and errors to standard error.
- No network access, no configuration file and no dependencies; flags only.

## FAQ

**Does it change my files?**
No. nijop only reads its input and never writes to it.

**Can it check many files at once?**
Yes. Pass them all on the command line; the exit status covers the whole run.

## Background

Practical SHA-1 collisions were shown in 2017 with the SHAttered attack. Public certificate authorities stopped issuing SHA-1 certificates in 2016. The algorithm is read from the DER structure, not from file names or comments. A trusted root's own signature is not checked by browsers, but every certificate below it is.

## Limitations

It reads PEM text only; DER binary files and PKCS#12 bundles are not supported.

## License

MIT. See [LICENSE](LICENSE).
