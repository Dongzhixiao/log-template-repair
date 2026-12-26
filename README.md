# Log template repair

Python 3.10+. Use one UTF-8 CSV per batch with `Content` and `EventTemplate` columns. The wildcard is `<*>`.

```csv
Content,EventTemplate
open /etc/conf/a.ini,open /<*>/conf/<*>
```

```sh
python -m pip install regex==2026.4.4
python repair.py input.csv > output.csv
```

```python
from repair import repair

assert repair("open /<*>/conf/<*>", ["open /etc/conf/a.ini"]) == "open <*>"
```

Use `repair(template, samples, history=())` or `repair_batch(templates, messages, history=())` with consistently preprocessed inputs. The CSV command uses empty history.
