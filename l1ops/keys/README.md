# Devnet/testnet4 key material (PUBLIC, test-only)

Every `.seed` / `.secp` file here is a **devnet key**: the shared public
`ecycl1-testnet4` chain's validators, wallets, authorities, and bridge
hot keys. The genesis file embeds the matching public keys, so none of
this is secret — it exists so anyone can reproduce the acceptance
battery against the public devnet.

**No mainnet key is ever stored in this repository.** Mainnet keys are
generated on an air-gapped host by
`deploy/mainnet/ceremony/offline_genesis_ceremony.sh`, which creates
fresh `val*.seed` files from `/dev/urandom` and never touches a network.
