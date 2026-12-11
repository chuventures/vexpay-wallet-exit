# VEX Pay wallet exit (Solana)

Sal de tu billetera VEX Pay en Solana sin VEX Pay. / Leave your VEX Pay Solana wallet without VEX Pay.

**Página / Page:** https://chuventures.github.io/vexpay-wallet-exit/

- Static page and a command-line tool, no dependencies, no server. It reads your wallet from any Solana RPC you choose and sends everything to an address you pick, signed with your backup key (your 12 recovery words, or a key exported from Phantom). You pay the network fee yourself.
- Your words and keys never leave your browser or computer: they are only used to sign, and the signed transaction goes only to the RPC you choose.
- **VEX Pay will never ask for your 12 words.** Type them only on this page (or run it yourself, below), never in a chat or a form.

## Run it yourself

```
git clone https://github.com/chuventures/vexpay-wallet-exit
cd vexpay-wallet-exit
python3 -m http.server 8000   # then open http://localhost:8000
node cli.mjs find --phrase-file words.txt --cluster mainnet-beta   # command-line tool (Node 22+)
node cli.mjs exit --phrase-file words.txt --to <your address> --dry-run
node test.mjs                  # self-checks
```

## Status

The mainnet program id is published here at launch. Until then the page works on devnet (test money only).

This repository is a read-only mirror of `packages/vexpay/wallet-program/exit` in the VEX Pay monorepo. MIT licensed.
