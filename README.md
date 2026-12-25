# SHRINCS

This repository is the staging ground for work on the SHRINCS specification document and accompanying BIPs.

> [!WARNING]
>
> All code and cryptography specified in this repository are highly experimental and subject to change.
>
> Formal security proofs and optimized implementations are forthcoming as future work.


## Templating

The SHRINCS specification in [`SHRINCS.md`](./SHRINCS.md) includes Python reference code and documentation defined inline at [`impl/shrincs.py`](./impl/shrincs.py). We use simple templating to pull Python code and docstrings from `shrincs.py`.

If you wish to make changes to the specification of SHRINCS functions inside of a `<!-- DOC START xyz -->` ... `<!-- DOC END xyz -->` templating envelope, please make the changes directly in `shrincs.py` first, and then run `make template`.

>[!WARNING]
> Running the templating script will overwrite `SHRINCS.md`. Make sure you have saved and committed other important changes first!

```sh
make template
```

A simple git pre-commit validation hook is available in [`tools/pre-commit`](./tools/pre-commit), to remind you to run the templating script if needed before committing.

```
git show HEAD:tools/pre-commit > .git/hooks/pre-commit
chmod +x .git/hooks/pre-commit
```


## BIP draft

`make bip-shrincs` regenerates the specification, then writes `bips/bip-0363.md` and its auxiliary files under `bips/bip-0363/`.
To propose the draft, copy the contents of `bips/` into the root of a checkout of the BIPS repository and open a pull request.
