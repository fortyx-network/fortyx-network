/* FORTRESS read-only control center. All data comes from local validated API. */
(() => {
  'use strict';
  const $ = id => document.getElementById(id);
  const I18N = window.FORTYX_I18N;
  const t = (key, params) => I18N ? I18N.t(key, params) : key;
  const localeTag = () => I18N ? I18N.locale() : 'ja-JP';
  const state = {view:'overview', overview:null, blocksPage:1, txPage:1, blocksTotal:0, txTotal:0, busy:false};
  const names = {overview:t('dash.view.overview'),blocks:t('dash.view.blocks'),transactions:t('dash.view.transactions'),network:t('dash.view.network'),p2p:t('dash.view.p2p'),shards:t('dash.view.shards'),contracts:t('dash.view.contracts'),agents:t('dash.view.agents'),ai:t('dash.view.ai'),evm:t('dash.view.evm'),tools:t('dash.view.tools'),wallet:t('dash.view.wallet'),ide:t('dash.view.ide'),quantum:t('dash.view.quantum'),bridge:t('dash.view.bridge'),faucet:t('dash.view.faucet'),staking:t('dash.view.staking'),swap:t('dash.view.swap'),docs:t('dash.view.docs'),links:t('dash.view.links')};
  const nf = n => (typeof n === 'number' ? n.toLocaleString(localeTag()) : (n ?? '—'));
  const h = v => String(v ?? '—').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  const short = (value, length=18) => {const t=String(value??'—');if(t.length<=length)return t;const tail=Math.min(6,Math.max(4,Math.floor(length/3)));return t.slice(0,Math.max(6,length-tail-1))+'…'+t.slice(-tail)};
  const KIND_LABEL={transfer:()=>t('ex.kind.transfer'),evm_raw_transfer:()=>t('ex.kind.evm_raw_transfer'),evm_raw_contract:()=>t('ex.kind.evm_raw_contract'),evm_envelope:()=>t('ex.kind.evm_envelope'),evm_fund:()=>t('ex.kind.evm_fund'),deploy_contract:()=>t('ex.kind.deploy_contract'),function_call:()=>t('ex.kind.function_call'),create_account:()=>t('ex.kind.create_account'),delete_account:()=>t('ex.kind.delete_account'),add_key:()=>t('ex.kind.add_key'),delete_key:()=>t('ex.kind.delete_key'),stake:()=>t('ex.kind.stake'),delegate:()=>t('ex.kind.delegate'),undelegate:()=>t('ex.kind.undelegate'),withdraw_delegated:()=>t('ex.kind.withdraw_delegated'),claim_staking_rewards:()=>t('ex.kind.claim_staking_rewards'),distribute_staking_rewards:()=>t('ex.kind.distribute_staking_rewards'),slash_equivocation:()=>t('ex.kind.slash_equivocation'),bridge_lock:()=>t('ex.kind.bridge_lock'),bridge_mint:()=>t('ex.kind.bridge_mint'),bridge_burn:()=>t('ex.kind.bridge_burn'),bridge_release:()=>t('ex.kind.bridge_release'),amm_swap:()=>t('ex.kind.amm_swap'),amm_create_pool:()=>t('ex.kind.amm_create_pool'),amm_add_liquidity:()=>t('ex.kind.amm_add_liquidity'),amm_remove_liquidity:()=>t('ex.kind.amm_remove_liquidity'),stark_deposit:()=>t('ex.kind.stark_deposit'),stark_spend:()=>t('ex.kind.stark_spend'),stark_withdraw:()=>t('ex.kind.stark_withdraw'),agent_transfer:()=>t('ex.kind.agent_transfer'),agent_call_contract:()=>t('ex.kind.agent_call_contract'),set_policy:()=>t('ex.kind.set_policy')};
  const kindLabel=k=>KIND_LABEL[k]?KIND_LABEL[k]():(k||'—');

  const blank = msg => `<tr><td colspan="8"><div class="empty">${h(msg)}</div></td></tr>`;
  const url = (type, value) => `data-detail="${h(type)}" data-value="${h(value)}"`;
  const link = (type, value, text) => `<a href="#detail/${encodeURIComponent(type)}/${encodeURIComponent(value)}" ${url(type,value)} title="${h(value)}">${h(text??short(value))}</a>`;
  const show = (id, text) => {const e=$(id); if(e) e.textContent=text;};
  const showNum = (id, value) => {const e=$(id); if(e && !(window.FortyxMotion && window.FortyxMotion.countUp(e, value))) show(id, nf(value));};
  async function api(path){const controller=new AbortController();const timer=setTimeout(()=>controller.abort(),12000);try{const r=await fetch(path,{cache:'no-store',signal:controller.signal});const body=await r.json();if(!r.ok)throw Error(body.error||`HTTP ${r.status}`);return body;}finally{clearTimeout(timer)}}
  const networkLabel = d => !d?t('dash.net.checking'):d.network_condition==='quorum_observed'?t('dash.net.ok'):d.network_condition==='single'?t('dash.net.single'):d.network_condition==='offline'?t('dash.net.offline'):t('dash.net.review');
  function setConnection(d){
    const cond=d?.network_condition||'offline';const cls=(cond==='quorum_observed'||cond==='single')?'online':(cond==='degraded'?'warn':'offline');
    for(const id of ['sidebar-dot','top-dot']){const el=$(id);if(el)el.className='pulse-dot '+cls;}
    show('side-health',networkLabel(d));show('top-health',networkLabel(d));show('side-height',d?`BLOCK #${nf(d.height)}`:t('dash.ledgerUnavailable'));
    show('diag-network',networkLabel(d));
  }
  function error(message){$('error-banner').classList.remove('hidden');show('error-text',message);setConnection(null);const ch=$('activity-chart');if(ch&&!state.overview)ch.innerHTML='<div class="empty">'+h(t('dash.error.noData'))+'</div>'}
  function clearError(){$('error-banner').classList.add('hidden')}
  function nodeHTML(n){return `<div class="node-row"><div class="node-avatar ${n.online?'':'down'}">${n.index+1}</div><div class="node-data"><strong>${h(t('dash.node.label',{n:n.index+1}))}</strong><small>${n.online?h(t('dash.node.height',{height:nf(n.height)}))+' · <span class="mono">'+h(short(n.latest_hash,16))+'</span>':'Port '+n.port+' · '+t('dash.node.noResponse')}</small></div><span class="node-state ${n.online?'':'down'}">${h(n.online?t('dash.node.online'):t('dash.node.offline'))}</span></div>`}
  function overviewRender(data){
    state.overview=data;
    clearError();setConnection(data);
    showNum('metric-height',data.height);showNum('metric-txs',data.total_transactions);show('metric-nodes',data.nodes.length?`${data.online_nodes}/${data.validators}`:'1/1');
    show('metric-nodes-foot',data.nodes.length?t('dash.nodes.sameHead',{matching:data.matching_head_nodes,quorum:data.quorum_threshold}):t('dash.nodes.singleDev'));
    showNum('metric-contracts',data.contracts);show('chain-id-mini',data.chain_id);show('info-signature-mini',data.signature_algorithm);show('q-current',data.signature_algorithm);show('info-chain',data.chain_id);show('info-signature',data.signature_algorithm);
    show('info-root',short(data.state_root,27));$('info-root').title=data.state_root;
    show('info-source',t('dash.source.revalidated',{node:data.source_node}));show('info-mode',data.consensus_mode);
    show('verify-tag',data.snapshot_verified?'VERIFIED':'UNVERIFIED');
    showNum('parallel-tx',data.parallel.transactions);showNum('parallel-waves',data.parallel.wave_count);showNum('parallel-concurrency',data.parallel.peak_parallel);showNum('parallel-cross',data.parallel.cross_shard_transfers);
    show('net-online',data.nodes.length?`${data.online_nodes}/${data.validators}`:'1 / 1');show('net-quorum',data.nodes.length?`${data.quorum_threshold}`:'1');show('net-matching',data.nodes.length?`${data.matching_head_nodes}`:'1');show('quorum-tag',networkLabel(data));
    show('diag-sig',data.signature_algorithm);show('live-label',data.network_condition==='quorum_observed'||data.network_condition==='single'?'● LOCAL LIVE':t('dash.live.checkConnection'));show('diag-source',`node${data.source_node}`);
    show('snapshot-warnings',data.snapshot_warnings.length?data.snapshot_warnings.join(' | '):t('dash.snapshot.ok'));
    show('last-updated',t('dash.updated',{time:new Date(data.sampled_at).toLocaleTimeString(localeTag(),{hour:'2-digit',minute:'2-digit',second:'2-digit'})}));
    const chart=$('activity-chart');chart.innerHTML='';
    const max=Math.max(1,...data.activity.map(x=>x.count));
    if(!data.activity.length)chart.innerHTML='<div class="empty">'+h(t('dash.chart.empty'))+'</div>';
    else {if(!chart.dataset.drawn){chart.classList.add('fx-chart-in');chart.dataset.drawn='1';} data.activity.forEach((x,i)=>{const shell=document.createElement('div');shell.className='bar-shell';const b=document.createElement('div');b.className='bar'+(i===data.activity.length-1?' latest':'');b.style.setProperty('--i',i);b.style.height=Math.max(4,Math.round(78*x.count/max))+'%';b.title=t('dash.bar.title',{height:x.height,count:x.count});const v=document.createElement('span');v.className='bar-val';v.textContent=nf(x.count);b.append(v);const hl=document.createElement('span');hl.className='bar-h';hl.textContent='#'+nf(x.height);shell.append(b,hl);chart.append(shell)});}
    show('activity-count',data.activity.length?t('dash.chart.lastN',{count:nf(data.activity.length)}):t('dash.chart.empty'));
    $('overview-nodes').innerHTML=data.nodes.length?data.nodes.map(nodeHTML).join(''):'<div class="empty">'+h(t('dash.nodes.singleMode'))+'</div>';
    $('validator-grid').innerHTML=data.nodes.length?data.nodes.map(n=>`<article class="validator-card">${nodeHTML(n)}<dl><div><dt>${t('dash.val.port')}</dt><dd>${n.port}</dd></div><div><dt>${t('dash.val.height')}</dt><dd>${n.online?nf(n.height):'—'}</dd></div><div><dt>${t('dash.val.latestHash')}</dt><dd class="mono">${n.online?h(short(n.latest_hash,32)):'—'}</dd></div><div><dt>${t('dash.val.state')}</dt><dd>${n.online?t('dash.val.responding'):t('dash.node.noResponse')}</dd></div></dl></article>`).join(''):'<div class="empty">'+h(t('dash.nodes.singleModeIs'))+'</div>';
  }
  async function refreshOverview(){
    if(state.busy)return;state.busy=true;
    try{const data=await api('/api/overview');overviewRender(data);await loadRecentBlocks();try{const sh=await api('/api/shards');showNum('hero-shards',sh.shard_count);}catch(_){show('hero-shards','—');}loadVisitors();loadStarkx();}
    catch(e){error(t('dash.error.explorerFetch',{message:e.message}))}
    finally{state.busy=false}
  }
  // ZK-STARK pool panel (quantum view): replace the static snapshot
  // text with live aggregates from /api/starkx. On any failure (or a
  // chain whose pool is not activated) the server-rendered snapshot
  // text is left untouched, so the panel never shows broken values.
  async function loadStarkx(){
    const el=$('starkx-pool-state');if(!el)return;
    try{
      const d=await api('/api/starkx');
      if(!d||!d.activated)return;
      el.textContent=t('idx.starkx.004',{height:nf(d.height),shielded:nf(d.total_shielded),escrow:nf(d.escrow_balance),commitments:nf(d.commitments),nullifiers:nf(d.nullifiers),leaves:nf(d.leaf_count)});
    }catch(_){/* keep the static snapshot text */}
  }
  async function loadVisitors(){
    const rows=$('visitors-rows');if(!rows)return;
    try{
      const data=await api('/api/visitors');
      const days=Array.isArray(data.days)?data.days:[];
      const today=days.length?days[0]:{visitors:0,pv:0};
      showNum('visitors-today',today.visitors);showNum('visitors-today-pv',today.pv);
      const tag=$('visitors-since');
      if(tag){if(data.since){tag.textContent=t('idx.visitors.008',{date:data.since});tag.style.display='';}else{tag.style.display='none';}}
      rows.innerHTML=days.length?days.map(d=>`<tr><td>${h(d.date)}</td><td>${nf(d.visitors)}</td><td>${nf(d.pv)}</td></tr>`).join(''):blank(t('dash.chart.empty'));
    }catch(e){rows.innerHTML=blank(e.message)}
  }
  async function loadRecentBlocks(){
    try{const data=await api('/api/blocks?limit=5');$('overview-blocks').innerHTML=data.items.length?data.items.map(b=>`<tr><td>${link('block',b.height,'#'+b.height)}</td><td class="mono">${link('block',b.height,short(b.hash,20))}</td><td>${b.transactions}</td><td>${b.signatures}</td></tr>`).join(''):blank(t('dash.blocks.noneYet'));}
    catch(e){$('overview-blocks').innerHTML=blank(e.message)}
  }
  async function loadBlocks(){
    try{const data=await api(`/api/blocks?limit=20&page=${state.blocksPage}`);state.blocksTotal=data.total;show('blocks-count',t('dash.count.blocks',{count:nf(data.total)}));show('blocks-page',t('dash.page',{page:state.blocksPage,total:Math.max(1,Math.ceil(data.total/20))}));
      $('all-blocks').innerHTML=data.items.length?data.items.map(b=>`<tr><td>${link('block',b.height,'#'+b.height)}</td><td class="mono">${link('block',b.height,short(b.hash,22))}</td><td>${nf(b.transactions)}</td><td>${nf(b.signatures)}</td><td>${h(b.certificate_mode)}</td></tr>`).join(''):blank(t('dash.blocks.nonePage'));$('blocks-prev').disabled=state.blocksPage===1;$('blocks-next').disabled=state.blocksPage*20>=data.total;
    }catch(e){$('all-blocks').innerHTML=blank(e.message)}
  }
  async function loadTransactions(){
    try{const data=await api(`/api/transactions?limit=25&page=${state.txPage}`);state.txTotal=data.total;show('tx-count',t('dash.count.transactions',{count:nf(data.total)}));show('tx-page',t('dash.page',{page:state.txPage,total:Math.max(1,Math.ceil(data.total/25))}));
      $('all-transactions').innerHTML=data.items.length?data.items.map(x=>`<tr><td class="mono">${link('transaction',x.hash,short(x.hash,16))}</td><td><span class="tx-kind" title="${h(x.kind)}">${h(kindLabel(x.kind))}</span></td><td>${x.sender?link('account',x.sender,short(x.sender,16)):'<span class="muted-na">—</span>'}</td><td>${x.recipient?link('account',x.recipient,short(x.recipient,16)):'<span class="muted-na">—</span>'}</td><td>${nf(x.amount)}</td><td>${link('block',x.height,'#'+x.height)}</td></tr>`).join(''):blank(t('dash.tx.noneConfirmed'));$('tx-prev').disabled=state.txPage===1;$('tx-next').disabled=state.txPage*25>=data.total;
    }catch(e){$('all-transactions').innerHTML=blank(e.message)}
  }
  async function loadContracts(){try{const data=await api('/api/contracts');$('contracts-table').innerHTML=data.length?data.map(c=>`<tr><td>${link('contract',c.address,c.name)}</td><td class="mono">${link('contract',c.address,short(c.address,22))}</td><td>${c.functions}</td><td class="mono">${h(short(c.code_hash,17))}</td></tr>`).join(''):blank(t('dash.contracts.none'))}catch(e){$('contracts-table').innerHTML=blank(e.message)}}
  async function loadAgents(){
    try {
      const data=await api('/api/agents');
      show('agents-count',t('dash.count.agents',{count:nf(data.count)}));
      $('agents-table').innerHTML=data.items.length?data.items.map(a=>`<tr>
        <td class="mono">${link('account',a.owner,short(a.owner,17))}</td>
        <td class="mono">${h(short(a.agent_address,17))}<small> ${h(a.agent_algorithm)}</small></td>
        <td>${a.max_calls?nf(a.remaining_calls)+' / '+nf(a.max_calls):t('dash.agents.noOps')}</td>
        <td>${nf(a.expires_height)}</td>
        <td>${a.expired?t('dash.agents.expired'):t('dash.agents.active')}</td>
      </tr>`).join(''):blank(t('dash.agents.none'));
    } catch(e){$('agents-table').innerHTML=blank(e.message)}
  }
  async function loadShards(){
    try{
      const data=await api('/api/shards');
      showNum('shard-count',data.shard_count);showNum('hero-shards',data.shard_count);show('shard-block','#'+nf(data.latest_block));
      showNum('shard-cross',data.latest_block_cross_shard_txs);showNum('shard-peak',data.latest_block_safe_parallel);
      $('shards-table').innerHTML=data.shards.map(s=>`<tr><td>Shard ${s.id}</td><td>${nf(s.accounts)}</td><td>${nf(s.contracts)}</td><td class="mono" title="${h(s.state_root)}">${h(short(s.state_root,24))}</td></tr>`).join('');
    }catch(e){$('shards-table').innerHTML=blank(e.message)}
  }
  let ammPools=[];let ammCmd='';
  async function loadSwap(){
    try{
      const d=await api('/api/amm');ammPools=d.pools||[];
      showNum('amm-pool-count',d.pool_count);show('amm-fee',(d.fee_bps/100)+'%');
      const sel=$('amm-pool');const keep=sel.value;
      if(!ammPools.length){$('amm-pools').innerHTML='<tr><td colspan="5">'+h(t('dash.swap.none'))+'</td></tr>';sel.innerHTML='';return}
      $('amm-pools').innerHTML=ammPools.map(p=>'<tr><td class="mono">'+h(p.asset_a)+' / '+h(p.asset_b)+'</td><td>'+nf(p.reserve_a)+'</td><td>'+nf(p.reserve_b)+'</td><td>'+nf(p.total_shares)+'</td><td>'+h(p.price_a_in_b==null?'—':Number(p.price_a_in_b).toFixed(6))+'</td></tr>').join('');
      sel.innerHTML=ammPools.map(p=>'<option value="'+h(p.pool_id)+'">'+h(p.asset_a)+' / '+h(p.asset_b)+'</option>').join('');
      if(keep&&ammPools.some(p=>p.pool_id===keep))sel.value=keep;
    }catch(e){error(e.message)}
  }
  function ammPool(){return ammPools.find(p=>p.pool_id===$('amm-pool').value)}
  async function ammQuote(){
    const p=ammPool();const assetIn=$('amm-asset-in').value;const amountIn=$('amm-amount-in').value.trim();
    if(!p||!/^\d+$/.test(amountIn)||amountIn==='0'){show('amm-quote-result',t('dash.swap.checkInput'));return}
    try{
      const q=await api('/api/amm/quote?asset_a='+encodeURIComponent(p.asset_a)+'&asset_b='+encodeURIComponent(p.asset_b)+'&asset_in='+encodeURIComponent(assetIn)+'&amount_in='+encodeURIComponent(amountIn));
      $('amm-min-out').value=q.amount_out;
      show('amm-quote-result',t('dash.swap.quoteLine',{amountOut:q.amount_out,assetOut:q.asset_out,impact:q.price_impact_bps}));
    }catch(e){show('amm-quote-result',t('dash.swap.quoteFailed',{message:e.message}))}
  }
  function ammCommand(e){
    e.preventDefault();
    const p=ammPool();const who=$('amm-wallet').value.trim();const assetIn=$('amm-asset-in').value;const amountIn=$('amm-amount-in').value.trim();const minOut=$('amm-min-out').value.trim();const evm=$('amm-evm').value.trim();
    if(!p||!who||!/^\d+$/.test(amountIn)||!/^\d+$/.test(minOut)){show('amm-result',t('dash.swap.checkInput'));return}
    ammCmd='python -m fortress.network --home .fortyx-fyx-devnet amm-swap --from-wallet '+who+' --pool-id '+p.pool_id+' --asset-in '+assetIn+' --amount-in '+amountIn+' --min-out '+minOut+(evm?' --evm-address '+evm:'');
    show('amm-result',ammCmd);$('amm-copy').disabled=false;
  }
  async function loadP2p(){
    // Public P2P plane panel. Every value is written with textContent (via
    // show/nf) — the status file is node-written but treated as untrusted,
    // so nothing from it is ever interpolated into HTML.
    const num=(id,v)=>show(id,typeof v==='number'?nf(v):'—');
    try{
      const d=await api('/api/p2p/status');
      const none=d.source!=='node';
      const note=$('p2p-none-note');if(note)note.classList.toggle('hidden',!none);
      const modeNames={off:'OFF',highspeed:'HIGH-SPEED',privacy:'PRIVACY'};
      show('p2p-mode',none?t('dash.p2p.inactive'):(modeNames[d.mode]||'—'));
      const modeEl=$('p2p-mode');if(modeEl)modeEl.classList.toggle('good',!none&&d.enabled===true);
      show('p2p-mode-foot',none?t('dash.p2p.footNone'):d.mode==='privacy'?t('dash.p2p.footPrivacy'):d.mode==='highspeed'?t('dash.p2p.footHighspeed'):t('dash.p2p.footOff'));
      num('p2p-peers',d.peers_connected);num('p2p-discovered',d.peers_discovered);
      show('p2p-propagation',typeof d.last_propagation_ms==='number'?`${Math.round(d.last_propagation_ms)} ms`:'—');
      num('p2p-tx-announced',d.tx_announced);num('p2p-tx-received',d.tx_received);
      num('p2p-block-announced',d.block_announced);num('p2p-block-received',d.block_received);
      num('p2p-dropped-invalid',d.dropped_invalid);num('p2p-dropped-replay',d.dropped_replay);
      num('p2p-bootnodes',d.bootnodes_configured);
      show('p2p-transports',Array.isArray(d.transports)&&d.transports.length?d.transports.map(t=>String(t).toUpperCase()).join(' / '):'—');
      show('p2p-updated',d.updated_at||'—');
      show('p2p-source-tag','SOURCE '+(none?'NONE':'NODE'));
      const privacy=d.mode==='privacy';
      const fc=$('p2p-failclosed-tag');
      if(fc){fc.className='tag '+(d.fail_closed?'success':'danger')+(privacy?'':' hidden');fc.textContent=privacy?(d.fail_closed?t('dash.p2p.failClosedOn'):t('dash.p2p.failClosedOff')):'';}
      const torRow=$('p2p-tor-row');if(torRow)torRow.classList.toggle('hidden',!privacy);
      const torNames={unavailable:t('dash.p2p.tor.unavailable'),bootstrapping:t('dash.p2p.tor.bootstrapping'),ready:t('dash.p2p.tor.ready'),down:t('dash.p2p.tor.down')};
      show('p2p-tor-state',privacy?(torNames[d.tor_state]||'—'):'—');
    }catch(e){
      const note=$('p2p-none-note');if(note)note.classList.remove('hidden');
      show('p2p-mode',t('dash.p2p.inactive'));show('p2p-mode-foot',t('dash.p2p.fetchFailed'));
    }
  }
  function view(name, keepHash=false){if(!names[name])name='overview';state.view=name;document.querySelectorAll('.view').forEach(el=>el.classList.toggle('hidden',el.id!==`view-${name}`));document.querySelectorAll('[data-view]').forEach(el=>el.classList.toggle('active',el.dataset.view===name));show('page-title',names[name]);if(!keepHash)history.replaceState(null,'',`#${name}`);if(name==='blocks')loadBlocks();if(name==='transactions')loadTransactions();if(name==='contracts')loadContracts();if(name==='agents')loadAgents();if(name==='shards')loadShards();if(name==='p2p')loadP2p();if(name==='swap')loadSwap();if(name==='network'||name==='overview'||name==='tools'||name==='quantum')refreshOverview();window.scrollTo({top:0,behavior:'instant'});}
  const row=(key,value,copy=false)=>{const escaped=h(value??'—');return `<div class="detail-row"><label>${h(key)}</label><span class="detail-value mono">${escaped}</span>${copy?`<button type="button" data-copy="${escaped}">${t('dash.copy')}</button>`:''}</div>`};
  async function detail(type,value){
    $('detail-drawer').classList.remove('hidden');$('drawer-backdrop').classList.remove('hidden');show('detail-title',t('dash.detail.loading'));show('detail-category',type.toUpperCase());$('detail-content').innerHTML='<div class="empty fx-loading">'+h(t('dash.detail.loadingVerified'))+'</div>';
    const routes={block:'/api/block/',transaction:'/api/tx/',account:'/api/account/',contract:'/api/contract/'};if(!routes[type])return;
    try{const data=await api(routes[type]+encodeURIComponent(value));show('detail-title',type==='block'?t('dash.detail.block',{height:data.height}):type==='transaction'?t('dash.detail.transaction'):type==='contract'?data.name:t('dash.detail.account'));let html='';
      if(type==='block'){
        html+=row(t('dash.detail.blockHeight'),data.height)+row(t('dash.detail.blockHash'),data.hash,true)+row(t('dash.detail.parentHash'),data.parent_hash,true)+row(t('dash.detail.stateRoot'),data.state_root,true)+row(t('dash.detail.txRoot'),data.tx_root,true)+row(t('dash.detail.txCount'),data.transactions)+row(t('dash.detail.signatures'),data.signatures)+row(t('dash.detail.certMode'),data.certificate_mode);
        html+='<div class="details-heading">'+h(t('dash.detail.includedTxs'))+'</div>'+(data.txs.length?data.txs.map(x=>`<div class="detail-row">${link('transaction',x.hash,short(x.hash,34))} <span class="small">(${h(kindLabel(x.kind))})</span></div>`).join(''):'<div class="empty">'+h(t('dash.detail.noTxs'))+'</div>');
      }else if(type==='transaction'){
        html+=row(t('dash.detail.txHash'),data.hash,true)+row(t('dash.detail.kind'),kindLabel(data.kind)+(KIND_LABEL[data.kind]?' ('+data.kind+')':''))+row(t('dash.detail.blockHeight'),data.height)+row(t('dash.detail.sender'),data.sender,true)+row(t('dash.detail.recipient'),data.recipient,true)+row(t('dash.detail.amount'),data.amount)+row(t('dash.detail.fee'),data.fee)+row(t('dash.detail.merkleProof'),data.proof_verified?'VERIFIED':'FAILED');
        html+='<div class="details-heading">'+h(t('dash.detail.signedTxJson'))+'</div><pre class="raw-json">'+h(JSON.stringify(data.raw,null,2))+'</pre>';
      }else if(type==='account'){
        html+=row(t('dash.detail.address'),data.address,true)+row(t('dash.detail.balance'),nf(data.balance))+row('nonce',nf(data.nonce))+row(t('dash.detail.logicalShard'),data.partition)+row(t('dash.detail.agentSpent'),data.agent_spent);
        if(data.policy)html+='<div class="details-heading">'+h(t('dash.detail.policy'))+'</div><pre class="raw-json">'+h(JSON.stringify(data.policy,null,2))+'</pre>';
      }else{
        html+=row(t('dash.detail.contractAddress'),data.address,true)+row(t('dash.detail.codeHash'),data.code_hash,true)+row(t('dash.detail.owner'),data.owner,true)+row(t('dash.detail.publicFunctions'),Object.keys(data.functions).length);
        html+='<div class="details-heading">'+h(t('dash.detail.storage'))+'</div><pre class="raw-json">'+h(JSON.stringify(data.storage,null,2))+'</pre><div class="details-heading">'+h(t('dash.detail.functionDefs'))+'</div><pre class="raw-json">'+h(JSON.stringify(data.functions,null,2))+'</pre>';
      }
      $('detail-content').innerHTML=html;
    }catch(e){show('detail-title',t('dash.detail.fetchFailed'));$('detail-content').innerHTML='<div class="empty">'+h(e.message)+'</div>'}
  }
  function closeDetail(){$('detail-drawer').classList.add('hidden');$('drawer-backdrop').classList.add('hidden')}
  async function search(term){try{const data=await api('/api/search?q='+encodeURIComponent(term));await detail(data.type,data.value)}catch(e){error(t('dash.search.result',{message:e.message}))}}
  document.addEventListener('click',e=>{
    const nav=e.target.closest('[data-open-view],[data-view]');if(nav){e.preventDefault();view(nav.dataset.openView||nav.dataset.view);return}
    const item=e.target.closest('[data-detail]');if(item){e.preventDefault();detail(item.dataset.detail,item.dataset.value);return}
    const copied=e.target.closest('[data-copy]');if(copied){navigator.clipboard?.writeText(copied.dataset.copy).then(()=>{copied.textContent=t('dash.copied')}).catch(()=>{copied.textContent=t('dash.copyFailed')});return}
  });
  $('search-form').addEventListener('submit',e=>{e.preventDefault();const term=$('search').value.trim();if(term)search(term)});
  $('detail-close').addEventListener('click',closeDetail);$('drawer-backdrop').addEventListener('click',closeDetail);
  document.addEventListener('keydown',e=>{if(e.key==='Escape')closeDetail();if((e.ctrlKey||e.metaKey)&&e.key==='k'){e.preventDefault();$('search').focus()}});
  const langSel = $('lang-select');
  if (langSel && I18N) { langSel.value = I18N.lang(); langSel.addEventListener('change', () => { I18N.setLang(langSel.value); location.reload(); }); }
  $('refresh').addEventListener('click',()=>{refreshOverview();if(state.view==='blocks')loadBlocks();if(state.view==='transactions')loadTransactions();if(state.view==='contracts')loadContracts();if(state.view==='agents')loadAgents();if(state.view==='shards')loadShards();if(state.view==='p2p')loadP2p();if(state.view==='swap')loadSwap()});
  $('retry').addEventListener('click',refreshOverview);
  $('amm-quote').addEventListener('click',ammQuote);
  $('amm-swap-form').addEventListener('submit',ammCommand);
  $('amm-copy').addEventListener('click',()=>{if(!ammCmd)return;navigator.clipboard?.writeText(ammCmd).then(()=>{show('amm-copy',t('dash.copied'))})});
  for(const [name,axis,loader] of [['blocks','blocks',loadBlocks],['tx','tx',loadTransactions]]){for(const [suffix,delta] of [['prev',-1],['next',1]]){$(`${name}-${suffix}`).addEventListener('click',()=>{state[axis+'Page']+=delta;loader()})}}
  $('copy-diagnostics').addEventListener('click',()=>{const d=state.overview;if(!d){show('copy-diagnostics',t('dash.diag.noData'));return;}const summary={chain_id:d.chain_id,height:d.height,online_nodes:d.online_nodes,matching_head_nodes:d.matching_head_nodes,signature_algorithm:d.signature_algorithm,network_condition:d.network_condition,snapshot_warnings:d.snapshot_warnings};navigator.clipboard?.writeText(JSON.stringify(summary,null,2)).then(()=>{show('copy-diagnostics',t('dash.diag.copied'))})});
  const first=location.hash.slice(1).split('/')[0];view(names[first]?first:'overview');
  // Public read-only site: the server-rendered snapshot exists for crawlers and no-JS readers;
  // with JS the live UI shows the same data, so drop the duplicate. Wallet sending is disabled there.
  document.getElementById('server-rendered-snapshot')?.remove();
  const publicBanner=document.querySelector('.fyx-public-readonly');
  if(publicBanner){publicBanner.textContent=t('fx.public.banner');const w=$('wallet-open');if(w)w.hidden=true;}
  // Public faucet (owner-approved): show the limited claim form, hide operator-only CLI copy.
  if(publicBanner){const fv=$('view-faucet');if(fv){$('fyx-faucet-form')?.closest('article')?.classList.add('hidden');fv.querySelectorAll('.section-intro .tag,[data-i18n="idx.faucet.002"],[data-i18n="idx.faucet.010"]').forEach(el=>el.classList.add('hidden'));const pn=$('fyx-public-faucet-note');if(pn)pn.hidden=false;const fr=$('fyx-browser-faucet-result');if(fr)fr.textContent='';}}
  setInterval(()=>{if(!document.hidden){refreshOverview();if(state.view==='p2p')loadP2p()}},5000);
})();

/* FORTYX Solana bridge panel (public devnet bridge, 2026-11-30).
   Standalone block appended after the dashboard IIFE: talks to
   /api/bridge/* on this origin, to window.FORTYXBridge (FORTYX
   signing, in fyx_wallet_v13.js) and to wallet-standard Solana
   wallets for the wFYX burn. Test assets only. */
(() => {
  'use strict';
  const GATEWAY = '0xd8ea08d497e54b079bb007fac03b47e039221f0e';
  const WFYZ_MINT = 'JCZ2XyN5VCgZUdeTU6yvyMoVaYrhY24YRFfGr5X8oYv6';
  const $ = id => document.getElementById(id);
  const LS_KEY = 'fortyx.bridge.lockId';
  let lockId = null, lastStatus = null, inited = false;
  const PHASE_JA = {unknown:'不明', registered:'インテント受付済み（ロック待ち）', locked:'ロック済み（内部ミント処理中）', internal_minted:'内部ミント完了（Solana 発行処理中）', solana_minted:'wFYX 発行完了', burn_verified:'Solana バーン確認済み（FORTYX 側バーン待ち）', release_pending:'リリース処理中', released:'完了（FYX 返却済み）', locked_unregistered:'ロック済み（インテント未登録）'};
  async function api(path, opts) {
    const r = await fetch(path, Object.assign({cache: 'no-store'}, opts || {}));
    const b = await r.json().catch(() => ({}));
    if (!r.ok) throw Error(b.error || ('HTTP ' + r.status));
    return b;
  }
  function setMsg(id, msg) { const el = $(id); if (el) el.textContent = msg || ''; }
  function track(id) { lockId = id; try { localStorage.setItem(LS_KEY, id); } catch (e) {} render(); poll(); }
  async function poll() {
    if (!lockId) return;
    try { lastStatus = await api('/api/bridge/status?lock_id=' + lockId); render(); }
    catch (e) { setMsg('brg-track-msg', '状態取得に失敗: ' + e.message); }
  }
  function render() {
    const box = $('brg-track-box'); if (!box) return;
    if (!lockId) { box.style.display = 'none'; return; }
    box.style.display = '';
    $('brg-lock-id').textContent = lockId;
    const s = lastStatus, phase = s ? s.phase : 'registered';
    $('brg-phase').textContent = PHASE_JA[phase] || phase;
    const rec = s && s.record, lock = s && s.lock;
    let detail = '';
    if (lock) detail += 'ロック状態: ' + lock.status + ' / 金額: ' + lock.amount + ' FYX';
    if (rec && rec.solana_mint_tx) detail += '\nSolana mint tx: ' + rec.solana_mint_tx;
    if (rec && rec.burn_tx_signature) detail += '\nSolana burn tx: ' + rec.burn_tx_signature;
    if (rec && rec.last_error) detail += '\n最終エラー: ' + rec.last_error;
    if (s && s.stopped) detail += '\n（ブリッジは緊急停止中です）';
    $('brg-detail').textContent = detail;
    $('brg-burn-btn').style.display = phase === 'solana_minted' ? '' : 'none';
    $('brg-burn-fyx-btn').style.display = phase === 'burn_verified' ? '' : 'none';
  }
  async function doLock() {
    try {
      setMsg('brg-out-msg', '');
      const B = window.FORTYXBridge;
      if (!B) throw Error('ウォレットモジュールが読み込まれていません');
      const act = B.getActive();
      if (!act) throw Error('先に FORTYX ウォレットを作成／解錠してください');
      const amount = Number($('brg-amount').value);
      if (!Number.isSafeInteger(amount) || amount < 1 || amount > 100) throw Error('金額は 1〜100 FYX の整数で入力してください');
      const dest = $('brg-dest').value.trim();
      if (!/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(dest)) throw Error('Solana 宛先アドレスの形式が正しくありません');
      setMsg('brg-out-msg', 'インテント署名中…');
      const signed = await B.signIntent(dest, amount, WFYZ_MINT);
      setMsg('brg-out-msg', 'ロック取引を送信中…');
      await B.signAndSend('bridge_lock', act.address, amount, {dest_evm: GATEWAY});
      setMsg('brg-out-msg', 'インテントを登録中…');
      await api('/api/bridge/intent', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({intent: signed.intent})});
      setMsg('brg-out-msg', 'ロックを受け付けました。リレーが処理します。');
      track(signed.lockId);
    } catch (e) { setMsg('brg-out-msg', 'エラー: ' + e.message); }
  }
  const stdWallets = [];
  function wsRegister(w) {
    if (w && w.features && w.features['standard:connect'] && (w.chains || []).some(c => String(c).indexOf('solana:') === 0) && !stdWallets.includes(w)) stdWallets.push(w);
  }
  window.addEventListener('wallet-standard:register-wallet', e => {
    const d = e.detail;
    try {
      if (typeof d === 'function') d({registerWallet: wsRegister});
      else if (e.registerWallet) e.registerWallet(wsRegister);
      else if (d && d.features) wsRegister(d);
      else if (d && typeof d.registerWallet === 'function') d.registerWallet(wsRegister);
    } catch (err) {}
  });
  function announce() {
    let ev;
    try { ev = new CustomEvent('wallet-standard:app-ready', {detail: {registerWallet: wsRegister}}); }
    catch (e) { ev = document.createEvent('Event'); ev.initEvent('wallet-standard:app-ready', false, false); ev.detail = {registerWallet: wsRegister}; }
    try { ev.registerWallet = wsRegister; } catch (e) {}
    window.dispatchEvent(ev);
  }
  const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
  function b58encode(bytes) {
    let zeros = 0; while (zeros < bytes.length && bytes[zeros] === 0) zeros++;
    let n = Array.from(bytes), out = '';
    while (n.length) {
      let rem = 0; const next = [];
      for (const b of n) { const cur = rem * 256 + b, q = Math.floor(cur / 58); rem = cur % 58; if (next.length || q) next.push(q); }
      out = B58[rem] + out; n = next;
    }
    return '1'.repeat(zeros) + out;
  }
  function b64decode(s) { const bin = atob(s), out = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i); return out; }
  async function doSolanaBurn() {
    try {
      setMsg('brg-in-msg', '');
      if (!lastStatus || !lastStatus.record) throw Error('先にロックを追跡してください');
      const dest = lastStatus.record.intent.dest_address;
      announce();
      let wallet = null, account = null;
      for (const w of stdWallets) {
        if (!w.features['solana:signAndSendTransaction']) continue;
        for (const a of (w.accounts || [])) if (a.address === dest) { wallet = w; account = a; break; }
        if (wallet) break;
      }
      if (!wallet) throw Error('宛先アドレス ' + dest + ' を持つ Solana ウォレット（Phantom 等）が見つかりません。Connect Wallet で接続してください');
      setMsg('brg-in-msg', 'バーン取引を作成中…');
      const res = await api('/api/bridge/burn-tx', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({lock_id: lockId, user_pubkey: dest})});
      const txBytes = b64decode(res.tx_base64);
      setMsg('brg-in-msg', 'Solana ウォレットで署名してください…');
      const out = await wallet.features['solana:signAndSendTransaction'].signAndSendTransaction({account: account, transaction: txBytes, chain: 'solana:devnet'});
      const sig = b58encode(out[0].signature);
      await api('/api/bridge/burn-notify', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({lock_id: lockId, signature: sig})});
      setMsg('brg-in-msg', 'バーンを送信しました: ' + sig + '（確認後、FORTYX 側のバーンに進めます）');
      poll();
    } catch (e) { setMsg('brg-in-msg', 'エラー: ' + e.message); }
  }
  async function doFyxBurn() {
    try {
      setMsg('brg-in-msg', '');
      const B = window.FORTYXBridge, act = B && B.getActive();
      if (!act) throw Error('先に FORTYX ウォレットを作成／解錠してください');
      const amount = lastStatus && lastStatus.lock ? lastStatus.lock.amount : lastStatus.record.intent.amount;
      await B.signAndSend('bridge_burn', act.address, amount, {lock_id: lockId});
      setMsg('brg-in-msg', 'FORTYX 側のバーンを送信しました。リレーが FYX を返却します。');
      poll();
    } catch (e) { setMsg('brg-in-msg', 'エラー: ' + e.message); }
  }
  function init() {
    if (inited) return; inited = true; announce();
    const lb = $('brg-lock-btn'); if (lb) lb.addEventListener('click', doLock);
    const tb = $('brg-track-btn'); if (tb) tb.addEventListener('click', () => {
      const v = $('brg-track-input').value.trim().toLowerCase();
      if (/^[0-9a-f]{64}$/.test(v)) { lastStatus = null; track(v); }
      else setMsg('brg-track-msg', 'ロックIDは64桁の16進数で入力してください');
    });
    const sb = $('brg-burn-btn'); if (sb) sb.addEventListener('click', doSolanaBurn);
    const fb = $('brg-burn-fyx-btn'); if (fb) fb.addEventListener('click', doFyxBurn);
    try { const saved = localStorage.getItem(LS_KEY); if (saved && /^[0-9a-f]{64}$/.test(saved)) { lockId = saved; poll(); } } catch (e) {}
    setInterval(() => { const v = $('view-bridge'); if (v && !v.classList.contains('hidden') && lockId) poll(); }, 10000);
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init); else init();
})();
