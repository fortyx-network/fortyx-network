"""Split LOCAL private BFT devnet into minimally provisioned per-host folders.

Passwords/validator keys are NEVER copied to coordinator or unrelated peers.
This is a manual private-network experiment. Do not publish output folders or ZIP them.
"""
from __future__ import annotations
import argparse
import os
from pathlib import Path
from shutil import copy2
from .storage import load
from .network import configure_peers

class ProvisionError(ValueError):pass


def provision(home: Path, dest: Path) -> dict:
    home=Path(home).resolve();dest=Path(dest).resolve()
    if not home.is_dir() or dest==home or home in dest.parents or dest in home.parents:
        raise ProvisionError('source/destination must be disjoint directories')
    config=load(home/'network.json')
    if config.get('transport')!='mtls' or config.get('consensus')!='bft-lab' or not config.get('peer_hosts'):
        raise ProvisionError('requires explicit mTLS BFT private-IP topology')
    configure_peers(config)
    if dest.exists():
        raise ProvisionError('destination exists; refusing to overwrite existing keys')
    # Fail before creating any destination if required source files are missing.
    required=['network.json','tls/ca.pem','tls/cli.pem','tls/cli.key','wallets/faucet.json']
    for i in range(config['validator_count']):
        required += [f'node{i}/chain.json', f'node{i}/validator.json',
                     f'node{i}/locks.json',f'node{i}/bft.json',
                     f'tls/node{i}.pem',f'tls/node{i}.key']
    for relative in required:
        path=home/relative
        if not path.is_file() or path.is_symlink():
            raise ProvisionError('required file missing or symlink: '+relative)
    dest.mkdir(mode=0o700,parents=True)
    def bundle(name,files):
        root=dest/name
        root.mkdir(mode=0o700)
        for relative in files:
            target=root/relative;target.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
            copy2(home/relative,target)
            if target.suffix in ('.key',) or target.name in ('validator.json','faucet.json'):
                target.chmod(0o600)
    bundle('coordinator',['network.json','tls/ca.pem','tls/cli.pem','tls/cli.key','wallets/faucet.json'])
    for i in range(config['validator_count']):
        bundle(f'node{i}',['network.json','tls/ca.pem',f'tls/node{i}.pem',f'tls/node{i}.key',
                           f'node{i}/chain.json',f'node{i}/validator.json',
                           f'node{i}/locks.json',f'node{i}/bft.json'])
    return {'coordinator':str(dest/'coordinator'),
            'nodes':[str(dest/f'node{i}') for i in range(config['validator_count'])],
            'hosts':config['peer_hosts'], 'base_port':config['base_port'],
            'warning':'DEVNET ONLY; transfer each node folder separately over an encrypted authenticated channel'}


def main(argv=None):
    parser=argparse.ArgumentParser(description='Split PRIVATE mTLS/BFT research devnet keys into isolated folders')
    parser.add_argument('--home',required=True,type=Path)
    parser.add_argument('--dest',required=True,type=Path)
    a=parser.parse_args(argv)
    import json
    print(json.dumps(provision(a.home,a.dest),indent=2))

if __name__=='__main__':main()
