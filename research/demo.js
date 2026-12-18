// Both screens receive only the elapsed prefix of the same synthetic episode.
const scenes = {
 chain:'Вхід → процес → трафік',bf:'Серія відмов',spray:'Відмови різних користувачів',
 path:'Ланцюг входів',fanout:'Один користувач, багато хостів',
 pulse:'Періодичний трафік',normal:'Звичайна активність'
}
const mobileDemo=location.pathname!=='/'
let demoLast='', demoSeq=0, demoBusy=false, demoPending=''
function simulation(){
 main.innerHTML=box('Симуляція · навчальні журнали',
  '<div class="row" id="scenes">'+Object.entries(scenes).map(([key,name])=>'<button data-scene="'+key+'">'+name+'</button>').join('')+'</div>'+
  '<p>Вибір запускає новий епізод. Імена взято з Neo4j. Усі події синтетичні, окремі від навчальної доби.</p>'+
  '<div class="row"><button id="demoPause" disabled>Пауза</button><button id="demoClear">Скинути</button><small id="demoStatus">Підключення…</small></div>')+
  '<div id="demoStream" style="margin-top:14px"></div>'
 for(const b of document.querySelectorAll('[data-scene]'))b.onclick=()=>sendDemo(b.dataset.scene)
 $('#demoClear').onclick=()=>sendDemo('reset')
 demoLast=''
 sendDemo('state')
}
function presentDemo(v){
 const {rows,total,kind,paused}=v
 const finished=rows.length===total
 for(const b of document.querySelectorAll('[data-scene]'))b.classList.toggle('on',kind===b.dataset.scene)
 $('#demoPause').disabled=finished
 $('#demoPause').textContent=paused?'Продовжити':'Пауза'
 $('#demoPause').onclick=()=>sendDemo(paused?'resume':'pause')
 $('#demoStatus').textContent=!total?'Виберіть сценарій на Mac або на телефоні':
  scenes[kind]+' · '+(finished?'Завершено':paused?'Пауза':'Наживо')+' · '+rows.length+' / '+total
 if(!total){
  $('#demoStream').innerHTML=box('Очікування запуску',mobileDemo?'Торкніться назви сценарію. На Mac відкриється його граф.':'Відкрийте «Телефон» і відскануйте QR-код або виберіть сценарій угорі.')
  return
 }
 const matches=detect(v.limits,rows)
 const evidence=matches.map(m=>{
  const first=rows.findIndex((_,i)=>detect(v.limits,rows.slice(0,i+1)).some(a=>a.id===m.id))
  return '<div class="item"><b class="hot">'+e(m.title)+'</b><p>'+e(m.reason)+'</p><small>Перше спрацювання на події №'+(first+1)+' · '+clock(rows[first].t)+'</small></div>'
 }).join('')
 const log=rows.map((r,i)=>[i+1,clock(r.t),e(r.k),e(r.s)+' → '+e(r.d),r.bytes?fmt(r.bytes)+' Б':e(r.u)]).reverse()
 $('#demoStream').innerHTML=grid(
  box('Граф подій',graph(rows)+'<p>Час у журналі умовний. Відтворення прискорене.</p>'),
  box('Спрацювання · '+matches.length,(evidence||'<p class="mint">'+(finished?'Епізод завершено без спрацювань.':'Поки що жодне правило не спрацювало.')+'</p>')+
   '<details><summary>Пороги на момент запуску</summary>'+Object.entries(names).map(([k,t])=>'<p>'+t+' · '+e(v.limits[k])+'</p>').join('')+'</details>'))+
  '<div style="margin-top:14px">'+box('Журнал епізоду',table(['№','Час','Подія','Звідки → куди','Користувач / обсяг'],log))+'</div>'
}
async function sendDemo(action){
 if(action!=='state')document.dispatchEvent(new Event('demo-control'))
 if(demoBusy){if(action!=='state')demoPending=action;return}
 demoBusy=true
 try{
  const options=mobileDemo?{headers:{'X-Graph-SOC':'demo','X-Scene':action}}:
   {headers:{'X-Graph-SOC':'local','Content-Type':'application/json'},body:JSON.stringify({action,limits})}
  const r=await fetch('api/demo',{method:'POST',...options,signal:AbortSignal.timeout(6000)})
  if(!r.ok)throw Error()
  const v=await r.json()
  if(v.kind && v.seq!==demoSeq && !mobileDemo && tab!==14 && events){
   $('dialog[open]')?.close()
   go(14)
  }
  demoSeq=v.seq
  if(tab===14 && $('#demoStream') && JSON.stringify(v)!==demoLast){
   presentDemo(v)
   demoLast=JSON.stringify(v)
  }
 }catch(err){
  demoLast=''
  if($('#demoStatus'))$('#demoStatus').textContent='Немає зв’язку. Перевірте панель на Mac.'
  console.warn(err)
 }finally{
  demoBusy=false
  if(demoPending){const next=demoPending;demoPending='';sendDemo(next)}
 }
}
setInterval(()=>{if(events && (tab===14 || window.paired))sendDemo('state')},450)
