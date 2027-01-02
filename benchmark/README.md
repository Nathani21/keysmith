# Benchmark

`app/` is a small shop, in Python, JavaScript and TypeScript, with 88 cryptography mistakes planted on purpose among code that is fine. The benchmark runs every shipped scanner on it and counts what they find, what they miss and what they report by mistake.

**Do not copy code from `app/`.** It is never run, and it is not part of the skill that buyers get.

```
python benchmark/run.py           # print the score and write RESULTS.md
python benchmark/run.py --check   # fail if RESULTS.md is out of date
```

The latest score is in [RESULTS.md](RESULTS.md).

## How it counts

- A planted mistake ends in a marker, such as `# BAD KS001`.
- A finding for the same rule within two lines of the marker counts as found, because one statement can take several lines. One finding counts for one mistake.
- Every other finding is a false alarm, also one that sits next to a planted mistake.
- Planted mistakes that the scanner cannot find stay in the app and count as missed. Each guide in `skill/references/` lists what its rule misses, and the agent looks for those by hand.

## How far to trust it

The app was written before any scanner was run on it. The first run found 70 of 88, with no false alarms, counted as below. (Two markers were moved after that run: they were on the line that uses a fixed IV, and the scanner points at the line that defines it.) The common misses were then fixed, so **the score in RESULTS.md is better than you should expect on code that the scanner has never seen**. The first score is the fairer guess.

It is also one small app by one author. It shows that a change made the scanner better or worse, not how it does on your code.

## Adding a case

Add the code to `app/`, with a marker if it is a mistake, before you change a rule. Then run the benchmark and commit the new `RESULTS.md` with it.
