# Contributing to FlareTracer

Thanks for your interest!

## ⚠️ Code of Conduct

FlareTracer is an **authorized-security-testing tool**. Contributions that:

- Enable unauthorized attacks
- Add bypass/exploitation techniques
- Deanonymize third parties
- Target real, non-consenting systems

...will be **rejected immediately**.

## How to Contribute

1. Fork the repository
2. Create a branch (`git checkout -b feature/my-feature`)
3. Write tests for new code
4. Follow PEP 8 style
5. Open a PR with a clear description

## What We Welcome

- New passive recon sources (with API docs links)
- Bug fixes with test cases
- Documentation improvements
- Performance optimizations

## What We Do NOT Accept

- Exploitation features
- Attack logic
- Features that break the `--confirm-scope` gate
- Hardcoded API keys

## Testing

```bash
pytest tests/ -v