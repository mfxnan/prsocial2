# botprsocial — rekonstruksi arsitektural

Reverse-engineered with REA · by babu.

Rekonstruksi logika bot task Instagram (follow/like/comment) berdasarkan
pemetaan 114 fungsi dari artefak Cython publik. Implementasi sendiri:
tanpa sistem lisensi original dan tanpa string terenkripsinya.

## Jalan

```bash
pip install -r requirements.txt
python run.py
```

Cookie dimasukkan lewat prompt program dan tersimpan lokal saja.
Jangan pernah membagikan cookie ke siapa pun.

## Test offline

```bash
python -m unittest tests_offline
```
