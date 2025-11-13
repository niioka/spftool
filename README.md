# spftool

An SPF diagnostic tool was written by Rust.

## Usage

### Show SPF record

```console
$ docker run --rm ghcr.io/niioka/spftool/spftool show <DOMAIN>
```

### Check Domain

```console
$ docker run --rm ghcr.io/niioka/spftool/spftool check <DOMAIN> <IP>
```

### Simulate Check

```console
$ docker run --rm ghcr.io/niioka/spftool/spftool simulate <RECORD> <IP>
```