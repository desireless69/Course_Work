;(() => {
 const btn=document.createElement('button')
 $('header').append(btn)
 if(location.pathname!=='/'){
  document.body.classList.add('phone')
  $('header a').remove()
  const remote=document.createElement('button')
  remote.className='primary'
  remote.textContent='Пульт'
  remote.onclick=()=>{follow=false;label();if(events)go(14)}
  $('header').prepend(remote)
  $('header button[onclick]').textContent='↻ Знімок'
  let follow=false,last=''
  document.addEventListener('demo-control',()=>{follow=false;label()})
  const label=()=>btn.textContent=follow?'Синхронізація з Mac ✓':'Стежити за Mac'
  label()
  btn.onclick=()=>{follow=!follow;last='';label()}
  async function poll(){
   try{
    const r=await fetch('state',{cache:'no-store',signal:AbortSignal.timeout(5000)})
    if(!r.ok)throw Error()
    const v=await r.json()
    label()
    if(follow && events && v.limits && JSON.stringify(v)!==last){
     limits=v.limits
     alerts=detect(limits)
     chosen=alerts[v.chosen]?v.chosen:0
     go(v.tab)
     $('nav .on')?.scrollIntoView({block:'nearest',inline:'center'})
     last=JSON.stringify(v)
    }
   }catch{btn.textContent='Немає зв’язку з Mac'}
   setTimeout(poll,1800)
  }
  poll()
  return
 }
 const modal=document.createElement('dialog')
 document.body.append(modal)
 let timer
 btn.textContent='Телефон'
 async function request(action){
  const res=await fetch('/api/phone',{method:'POST',headers:{'X-Graph-SOC':'local','Content-Type':'application/json'},body:JSON.stringify({action,tab,chosen,limits})})
  const info=await res.json()
  if(!res.ok)throw Error(info.error||'Відкрийте панель через localhost.')
  return info
 }
 function watch(info){
  window.paired=!!info.url
  clearInterval(timer)
  btn.textContent=info.url?'Телефон · '+Math.ceil(info.remaining/60)+' хв':'Телефон'
  if(info.url)timer=setInterval(async()=>{
   try{
    const v=await request('sync')
    if(v.remaining===undefined){watch({});modal.close();return}
    btn.textContent='Телефон · '+Math.ceil(v.remaining/60)+' хв'
   }catch{btn.textContent='Перевірити зв’язок'}
  },1800)
 }
 async function show(action){
  modal.innerHTML='<p>Підготовка…</p>'
  if(!modal.open)modal.showModal()
  try{
   const info=await request(action)
   watch(info)
   if(action==='stop'){modal.close();return}
   modal.innerHTML='<h2>Graph SOC на телефоні</h2>'+(info.url?
    '<p>Наведіть камеру на QR-код. Для запуску навчального сценарію натисніть «Пульт». Натисніть «Стежити за Mac», щоб повторювати вибір вкладки, знахідки й порогів.</p><svg viewBox="0 0 '+info.size+' '+info.size+'" shape-rendering="crispEdges"><path fill="black" d="'+info.path+'"/></svg><code>'+e(info.url)+'</code><p>Щоб передати свіжий знімок Neo4j, зупиніть доступ і ввімкніть знову.</p>':
    '<p>Підключіть обидва пристрої до однієї довіреної мережі Wi-Fi. Доступ за посиланням діє 30 хвилин.</p><p>Локальний HTTP без шифрування. Використовуйте лише навчальні дані. Кожен, хто має посилання в цій мережі, зможе переглянути знімок і керувати симуляцією.</p>')+
    '<div class="row"><button class="primary">'+(info.url?'Зупинити доступ':'Увімкнути на 30 хв')+'</button><button>Закрити</button></div>'
   modal.querySelector('.primary').onclick=()=>show(info.url?'stop':'start')
  }catch(err){modal.innerHTML='<p class="hot">'+e(err.message)+'</p><button>Закрити</button>'}
  modal.querySelector('button:last-child').onclick=()=>modal.close()
 }
 btn.onclick=()=>show('status')
 request('status').then(watch).catch(()=>{})
})()
