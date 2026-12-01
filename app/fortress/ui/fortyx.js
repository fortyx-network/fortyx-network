/* FORTYX wallet inspection and local editor: no private keys, no automatic transactions. */
(() => {
  'use strict';
  const $ = id => document.getElementById(id);
  const I18N = window.FORTYX_I18N;
  const t = (key, params) => I18N ? I18N.t(key, params) : key;
  const localeTag = () => I18N ? I18N.locale() : 'ja-JP';
  const escapeHTML = s => String(s ?? '').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  const toggle = $('sidebar-toggle');
  if(toggle){toggle.addEventListener('click', () => {
    const open = document.querySelector('.sidebar').classList.toggle('open');
    toggle.setAttribute('aria-expanded',String(open));
  });}
  document.addEventListener('click', e => {
    if(e.target.closest('[data-view],[data-open-view]')) {
      document.querySelector('.sidebar')?.classList.remove('open');
      toggle?.setAttribute('aria-expanded','false');
    }
  });
  const addressForm = $('fyx-address-form');
  if(addressForm){addressForm.addEventListener('submit', async e => {
    e.preventDefault();
    const address=$('fyx-address').value.trim().toLowerCase();
    const result=$('fyx-address-result');
    if(!/^fort1[0-9a-f]{40}$/.test(address)) {
      result.textContent=t('fx.addr.invalidFormat');return;
    }
    result.textContent=t('fx.addr.querying');
    try {
      const [response, profileResponse]=await Promise.all([
        fetch('/api/account/'+encodeURIComponent(address), {cache:'no-store'}),
        fetch('/api/overview', {cache:'no-store'})
      ]);
      const value=await response.json();
      if(!response.ok)throw new Error(value.error || `HTTP ${response.status}`);
      if(!profileResponse.ok)throw new Error(t('fx.addr.profileError'));
      const profile=await profileResponse.json();
      const asset=profile.native_symbol==='FYX'?'FYX':t('fx.addr.legacyUnit');
      result.innerHTML='<strong>'+escapeHTML(t('fx.addr.resultTitle'))+'</strong>\n'+escapeHTML(t('fx.addr.resultBody',{address:value.address,balance:value.balance,asset:asset,nonce:value.nonce,partition:value.partition}));
    } catch(err) {result.textContent=t('fx.common.fetchFailed',{message:err.message});}
  });}
  // No private keys, signing, or transaction submission in this read-only UI.
  const cliHome='.fortyx-fyx-devnet';
  const fyxAddress=value=>/^fort1[0-9a-f]{40}$/.test(String(value).trim());
  const walletName=value=>/^[A-Za-z_][A-Za-z0-9_]{0,39}$/.test(String(value).trim());
  const positiveInt=(value,maximum)=>/^[1-9][0-9]*$/.test(String(value))&&Number.isSafeInteger(Number(value))&&Number(value)<=maximum;
  const commands={};
  const resultCommand=(name,value)=>{const output=$(name+'-result');output.textContent=value;commands[name]=value;const btn=$(name+'-copy');if(btn)btn.disabled=false;};
  for(const name of ['fyx-send','fyx-faucet','fyx-staking-command']){
    $(name+'-copy')?.addEventListener('click',()=>{if(commands[name]&&navigator.clipboard?.writeText)navigator.clipboard.writeText(commands[name]);});
  }
  $('fyx-send-form')?.addEventListener('submit',e=>{
    e.preventDefault();const who=$('fyx-send-wallet').value.trim(),to=$('fyx-send-to').value.trim(),amount=$('fyx-send-amount').value;
    if(!walletName(who)||!fyxAddress(to)||!positiveInt(amount,1000000)){$('fyx-send-result').textContent=t('fx.common.checkInput');return;}
    resultCommand('fyx-send',`python -m fortress.network --home ${cliHome} send --from-wallet ${who} --to ${to} --amount ${amount}`);
  });
  $('fyx-faucet-form')?.addEventListener('submit',e=>{
    e.preventDefault();const to=$('fyx-faucet-to').value.trim(),amount=$('fyx-faucet-amount').value;
    if(!fyxAddress(to)||!positiveInt(amount,1000)){$('fyx-faucet-result').textContent=t('fx.faucet.checkInput');return;}
    resultCommand('fyx-faucet',`python -m fortress.network --home ${cliHome} faucet --to ${to} --amount ${amount}`);
  });
  $('fyx-staking-command-form')?.addEventListener('submit',e=>{
    e.preventDefault();const who=$('fyx-staking-wallet').value.trim(),action=$('fyx-staking-action').value,amount=$('fyx-staking-amount').value;
    if(!walletName(who)||!['stake','unstake','withdraw-stake'].includes(action)||
       (action!=='withdraw-stake'&&!positiveInt(amount,1000000))){$('fyx-staking-command-result').textContent=t('fx.common.checkInput');return;}
    const suffix=action==='withdraw-stake'?'':` --amount ${amount}`;
    resultCommand('fyx-staking-command',`python -m fortress.network --home ${cliHome} ${action} --from-wallet ${who}${suffix}`);
  });
  async function refreshStaking(){
    const target=$('fyx-staking-overview');if(!target)return;
    try{const r=await fetch('/api/staking',{cache:'no-store'});const v=await r.json();if(!r.ok)throw new Error(v.error||'API error');
      target.textContent=t('fx.staking.overview',{totalStaked:v.total_staked,totalUnbonding:v.total_unbonding,positions:v.positions,unbondingBlocks:v.unbonding_blocks,totalDelegated:v.total_delegated||0,delegationUnbonding:v.delegation_unbonding||0,claimableRewards:v.claimable_rewards||0,distributions:(v.fee_funded_distributions||[]).length});
    }catch(err){target.textContent=t('fx.common.ledgerFailed',{message:err.message});}
  }
  document.addEventListener('click',e=>{if(e.target.closest('[data-view="staking"],[data-open-view="staking"]'))refreshStaking();});
  if(location.hash==='#staking')refreshStaking();
  $('fyx-staking-inspect-form')?.addEventListener('submit',async e=>{
    e.preventDefault();const addr=$('fyx-staking-address').value.trim(),out=$('fyx-staking-inspect-result');
    if(!fyxAddress(addr)){out.textContent=t('fx.staking.invalidAddress');return;}
    try{const r=await fetch('/api/staking/'+addr,{cache:'no-store'});const v=await r.json();if(!r.ok)throw new Error(v.error||'API error');
      const none=t('fx.staking.none');
      const delItems=Object.entries(v.delegations||{}).filter(([,x])=>x>0)
        .map(([id,x])=>`${id}: ${x} FYX`).join(', ');
      const unbItems=(v.delegation_unbonding||[])
        .map(x=>t('fx.staking.unlockItem',{amount:x.amount,height:x.unlock_height})).join(', ');
      out.textContent=t('fx.staking.inspectResult',{locked:v.locked,withdrawable:v.withdrawable,unbonding:JSON.stringify(v.unbonding)})
        +'\n'+t('fx.staking.inspectDelegations',{items:delItems||none})
        +'\n'+t('fx.staking.inspectDelegationUnbonding',{items:unbItems||none})
        +'\n'+t('fx.staking.inspectClaimable',{amount:v.claimable_rewards||0});
    }catch(err){out.textContent=t('fx.common.failed',{message:err.message});}
  });
  // External EVM wallet connection via wallet_connect.js (EIP-6963 +
  // WalletConnect). External wallets serve the EVM subledger (chain 913702)
  // only; native FYX transfers stay with the built-in FYX wallet.
  const rpcInput=$('eth-rpc-url');
  const rpcSave=$('eth-rpc-save');
  const rpcStatus=$('eth-rpc-status');
  if (rpcInput && rpcSave) {
    const defaultRpc=window.FORTYXWalletConnect?.configure()?.rpcUrl || '';
    if (defaultRpc.startsWith('https://')) rpcInput.value=defaultRpc;
    rpcSave.addEventListener('click', () => {
      try {
        const value=rpcInput.value.trim();
        window.FORTYXWalletConnect.configure({rpcUrl:value});
        if (rpcStatus) rpcStatus.textContent='RPCを設定しました。ウォレットでネットワークを追加・切替してください。接続成功の確認はMetaMask上で行います。';
      } catch(err) {
        if (rpcStatus) rpcStatus.textContent=String(err.message||err);
      }
    });
  }
  const ethButton=$('eth-connect');
  const ethResult=$('eth-connect-result');
  const ethModal=$('eth-wallet-modal');
  const ethList=$('eth-wallet-list');
  const ethActions=$('eth-connect-actions');
  const ethSwitch=$('eth-switch-network');
  const ethDisconnect=$('eth-disconnect');
  const wcApi=()=>window.FORTYXWalletConnect;
  const renderEthState=state=>{
    if(!ethResult)return;
    const note=wcApi()?wcApi().NATIVE_FYX_NOTE:'';
    if(state.status==='connected'||state.status==='wrong-network'){
      const bal=state.balanceWei!=null?t('fx.eth.balanceLine',{balance:state.balanceWei}):'';
      ethResult.textContent=(state.status==='wrong-network'
        ?t('fx.eth.wrongNetwork')
        :t('fx.eth.connected'))
        +t('fx.eth.addressLine',{account:state.account})
        +t('fx.eth.chainLine',{chainId:state.chainId??t('fx.common.unknown')})+bal
        +t('fx.eth.note')
        +(note?'\n'+note:'');
    } else if(state.status==='connecting'){
      ethResult.textContent=t('fx.eth.connecting');
    } else if(state.status==='rejected'){
      ethResult.textContent=t('fx.eth.rejected');
    } else if(state.status==='error'){
      ethResult.textContent=t('fx.eth.error',{message:state.lastError?.message||t('fx.common.unknownError')});
    } else {
      ethResult.textContent=t('fx.eth.disconnected');
    }
    if(ethActions)ethActions.hidden=!state.account;
    if(ethSwitch)ethSwitch.hidden=state.status!=='wrong-network';
  };
  if(ethButton&&ethResult){
    if(wcApi()){
      wcApi().subscribe(renderEthState);
      renderEthState(wcApi().getState());
    }
    ethButton.addEventListener('click',()=>{
      const api=wcApi();
      if(!api){ethResult.textContent=t('fx.eth.moduleMissing');return;}
      if(ethList){
        ethList.innerHTML='';
        for(const w of api.listWallets()){
          const btn=document.createElement('button');
          btn.type='button';btn.className='secondary-action wallet-option';
          const label=w.name+(w.rdns?'（'+w.rdns+'）':'');
          btn.textContent=w.enabled===false?label+t('fx.eth.unavailable',{reason:w.disabledReason||t('fx.common.unknownReason')}):label;
          btn.disabled=w.enabled===false;
          btn.addEventListener('click',async()=>{
            if(ethModal)ethModal.hidden=true;
            try{await api.connect(w.uuid);}catch(err){/* rejected/error states render via subscribe */}
          });
          ethList.appendChild(btn);
        }
      }
      if(ethModal)ethModal.hidden=false;
    });
    $('eth-wallet-close')?.addEventListener('click',()=>{if(ethModal)ethModal.hidden=true;});
    ethSwitch?.addEventListener('click',async()=>{try{await wcApi()?.ensureFortyxNetwork();}catch(err){/* state renders the outcome */}});
    ethDisconnect?.addEventListener('click',()=>{wcApi()?.disconnect();});
  }
  const sample='contract Vault {\n  storage balance: u64 = 0;\n}\n';
  $('forte-sample')?.addEventListener('click',()=>{if($('forte-source')){$('forte-source').value=sample;$('forte-result').textContent=t('fx.ide.sampleLoaded');}});
  $('forte-check')?.addEventListener('click',()=>{
    const s=$('forte-source').value, out=$('forte-result');
    if(s.length>250000){out.textContent=t('fx.ide.tooLong',{max:(250000).toLocaleString(localeTag())});return;}
    const stack=[],pairs={'}':'{',')':'(',']':'['};
    let issue='';
    // Bracket shape check, not parsing; string/comment-aware compilation still required.
    for(let i=0;i<s.length;i++){
      const c=s[i];
      if('{(['.includes(c))stack.push({c,i});
      else if('})]'.includes(c)){
        const prev=stack.pop();if(!prev||prev.c!==pairs[c]){issue=t('fx.ide.bracketMismatch',{pos:i+1});break;}
      }
    }
    if(!issue&&stack.length)issue=t('fx.ide.bracketUnclosed',{pos:stack.at(-1).i+1});
    if(!issue&&!/\bcontract\s+[A-Za-z_][A-Za-z_0-9]*\b/.test(s))issue=t('fx.ide.noContract');
    out.textContent=issue?t('fx.ide.checkPrefix',{issue:issue}):t('fx.ide.checkOk');
  });
  // Sidebar groups: collapsible sections with persisted state (fortyx.js is
  // the official UI's script; view switching itself stays in dashboard.js).
  // The group containing the active view is always expanded.
  const NAV_STORE='fortyx-nav-groups';
  let savedGroups={};
  try{savedGroups=JSON.parse(localStorage.getItem(NAV_STORE)||'{}')||{};}catch(_){savedGroups={};}
  const persistGroups=()=>{try{localStorage.setItem(NAV_STORE,JSON.stringify(savedGroups));}catch(_){/* storage unavailable: collapse state just won't persist */}};
  // Wrap each group's items in an inner track so collapse can animate via
  // grid-template-rows (0fr<->1fr) instead of a display snap (Task M).
  for(const items of document.querySelectorAll('.nav-group-items')){
    const inner=document.createElement('div');inner.className='nav-group-items-inner';
    while(items.firstChild)inner.appendChild(items.firstChild);
    items.appendChild(inner);
  }
  const setGroup=(group,collapsed)=>{
    group.classList.toggle('collapsed',collapsed);
    group.querySelector('.nav-group-head')?.setAttribute('aria-expanded',String(!collapsed));
  };
  for(const group of document.querySelectorAll('.nav-group')){
    const key=group.dataset.navGroup;
    // No saved choice yet: on shorter screens start the long developer/lab groups folded so
    // every group heading (incl. security) is visible without scrolling the sidebar.
    const defaultFolded=window.innerHeight<940&&(key==='dev'||key==='lab');
    setGroup(group,group.querySelector('.nav-item.active')?false:(key in savedGroups?savedGroups[key]===true:defaultFolded));
    group.querySelector('.nav-group-head')?.addEventListener('click',()=>{
      const collapsed=!group.classList.contains('collapsed');
      setGroup(group,collapsed);
      savedGroups[key]=collapsed;persistGroups();
    });
  }
  // Enable group transitions only after the persisted state is applied,
  // so a saved-collapsed group does not animate shut on page load.
  requestAnimationFrame(()=>requestAnimationFrame(()=>document.querySelector('.side-nav')?.classList.add('nav-ready')));
  document.addEventListener('click',e=>{
    const item=e.target.closest('[data-view],[data-open-view]');
    if(!item)return;
    const view=item.dataset.openView||item.dataset.view;
    const group=document.querySelector(`.nav-group .nav-item[data-view="${view}"]`)?.closest('.nav-group');
    if(group&&group.classList.contains('collapsed')){
      setGroup(group,false);
      savedGroups[group.dataset.navGroup]=false;persistGroups();
    }
  });
  $('forte-save')?.addEventListener('click',()=>{
    const src=$('forte-source').value;
    if(src.length>250000){$('forte-result').textContent=t('fx.ide.tooLong',{max:(250000).toLocaleString(localeTag())});return;}
    const blob=new Blob([src],{type:'text/plain;charset=utf-8'});
    const uri=URL.createObjectURL(blob);
    const a=document.createElement('a');a.href=uri;a.download='source.forte';document.body.appendChild(a);a.click();a.remove();
    setTimeout(()=>URL.revokeObjectURL(uri),1000);
    $('forte-result').textContent=t('fx.ide.saved');
  });
  // Motion system (Task M): headline numbers count up on FIRST reveal
  // only. dashboard.js delegates through window.FortyxMotion.countUp;
  // returning false makes it write the exact final value at once, which
  // is what live refreshes (every 5s) and reduced-motion users always
  // get — the displayed value is never left mid-animation.
  const reduceMotion=window.matchMedia?window.matchMedia('(prefers-reduced-motion: reduce)'):{matches:false};
  window.FortyxMotion={
    countUp(el,value){
      if(!el||typeof value!=='number'||!Number.isFinite(value))return false;
      if(reduceMotion.matches||el.dataset.fxCounted)return false;
      el.dataset.fxCounted='1';
      const format=n=>Math.round(n).toLocaleString(localeTag());
      const duration=750;const start=performance.now();
      const step=now=>{
        const p=Math.min(1,(now-start)/duration);
        const eased=1-Math.pow(1-p,3);
        el.textContent=format(value*eased);
        if(p<1)requestAnimationFrame(step);else el.textContent=format(value);
      };
      requestAnimationFrame(step);
      return true;
    }
  };
})();
