# mxmap

<p>
    <em>Find the mail provider of a domain from public DNS.</em>
</p>

mxmap reads the public DNS of a domain and names the cloud provider in its mail path, with a
score and the records behind it. It opens no connection to the mail servers.

## Install

Python 3.11 or newer. From the root of this repository:

```console
uv pip install '.[cli]'
```

The `cli` extra is for the `mxmap` command. The library needs no extra.

## Quick start

```console
$ mxmap mozilla.org wikipedia.org example.com
╭───────────────┬─────────┬───────┬─────────────────────┬────┬──────────┬──────────────────────────────────────────────╮
│ domain        │ mail    │ score │ summary             │ hq │ mx-owner │ evidence                                     │
├───────────────┼─────────┼───────┼─────────────────────┼────┼──────────┼──────────────────────────────────────────────┤
│ mozilla.org   │ google  │  0.94 │ MX at Google        │ us │ us       │ google  MX aspmx.l.google.com                │
│               │         │       │                     │    │          │ google  SPF include:_spf.google.com          │
│               │         │       │                     │    │          │ google  DKIM key published at                │
│               │         │       │                     │    │          │         google._domainkey.mozilla.org        │
│               │         │       │                     │    │          │ google  ASN 15169                            │
├───────────────┼─────────┼───────┼─────────────────────┼────┼──────────┼──────────────────────────────────────────────┤
│ wikipedia.org │ other   │  0.80 │ MX at wikimedia.org │ -  │ us       │ -                                            │
├───────────────┼─────────┼───────┼─────────────────────┼────┼──────────┼──────────────────────────────────────────────┤
│ example.com   │ unknown │  0.00 │ null MX: no mail    │ -  │ -        │ -                                            │
╰───────────────┴─────────┴───────┴─────────────────────┴────┴──────────┴──────────────────────────────────────────────╯
3 domains · google 1 · other 1 · unknown 1 · 2.2 s
```

```python
from mxmap import AsyncClassifier

result = await AsyncClassifier().classify("mozilla.org")
```

## License

MIT. See `LICENSE`.
