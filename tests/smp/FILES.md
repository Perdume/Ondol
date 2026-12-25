# 여러 코어에서 파일 만지기 (`filestress`)

`python3 tests/smp/run.py --smp 4 --time 10 [시험…]`: 온돌에서 `map cut count append lock kill name fd press`를 차례로 돌린다. 무엇을 보는지는 [PAGECACHE.md](../../docs/PAGECACHE.md) 11절.

- `--native`: 이 컴퓨터의 리눅스에서. 시험을 고치면 먼저 이것이 통과해야 한다.
- `--kernel ELF`: 이미 빌드한 커널로. `--seed`, `--rounds`: 되풀이.
- `-j N`: 기계 N개를 나란히. 붐비는 컴퓨터에서 드문 결함이 훨씬 잘 드러난다.
- `python3 tests/smp/sabotage.py`: 결함을 심은 커널에서 시험이 떨어지는지 본다(5분쯤).
