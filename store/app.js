const PRODUCTS=[
{id:'phones',name:'أحدث الهواتف الذكية',cat:'هواتف',icon:'📱',desc:'تشكيلة هواتف ذكية حديثة. اسألنا عن الموديلات المتوفرة اليوم.'},
{id:'accessories',name:'إكسسوارات الهواتف',cat:'إكسسوارات',icon:'🎧',desc:'جرابات، حمايات شاشة، شواحن، سماعات وإكسسوارات متنوعة.'},
{id:'screen',name:'استبدال الشاشات',cat:'صيانة',icon:'🔧',desc:'استبدال شاشات الهواتف باحترافية.'},
{id:'battery',name:'استبدال البطاريات',cat:'صيانة',icon:'🔋',desc:'استبدال بطاريات الهواتف.'},
{id:'software',name:'البرمجة وإصلاح البرمجيات',cat:'صيانة',icon:'💻',desc:'برمجة الهواتف وإصلاح مشاكل السوفتوير.'},
{id:'unlock',name:'فتح الشبكات',cat:'صيانة',icon:'🔓',desc:'فتح شبكات الهواتف المقفلة.'},
{id:'charge',name:'شحن الرصيد',cat:'خدمات',icon:'⚡',desc:'شحن رصيد لجميع الشبكات.'},
{id:'repair',name:'صيانة عامة للهواتف',cat:'صيانة',icon:'🛠️',desc:'فحص وصيانة أعطال الهواتف الذكية.'},
{id:'parts',name:'قطع غيار الهواتف',cat:'إكسسوارات',icon:'⚙️',desc:'قطع غيار للهواتف الذكية. اسألنا عن القطعة المناسبة لجهازك.'}];
const META_PRODUCTS={
'ABT-001':'هاتف Samsung Galaxy A15','ABT-002':'هاتف Samsung Galaxy A25',
'ABT-003':'هاتف Xiaomi Redmi Note 13','ABT-004':'هاتف Tecno Spark 20',
'ABT-005':'هاتف Infinix Hot 40','ABT-006':'شاحن سريع','ABT-007':'جراب هاتف',
'ABT-008':'زجاج حماية شاشة','ABT-009':'سماعات بلوتوث','ABT-010':'كابل شحن',
'ABT-011':'استبدال الشاشات','ABT-012':'استبدال البطاريات',
'ABT-013':'البرمجة وإصلاح البرمجيات','ABT-014':'فتح الشبكات',
'ABT-015':'شحن رصيد','ABT-016':'صيانة عامة للهواتف','ABT-017':'برمجة الهواتف',
'ABT-018':'إكسسوارات متنوعة','ABT-019':'قطع غيار الهواتف','ABT-020':'هواتف ذكية حديثة'};
function importMetaProducts(){try{const q=new URLSearchParams(location.search).get('products');if(!q)return;
 const c=cart();let changed=false;
 q.split(',').forEach(part=>{const m=part.trim().match(/^([A-Za-z0-9_-]+)(?::(\d+))?$/);if(!m)return;
  const id=m[1].toUpperCase(),qty=Math.min(99,Math.max(1,parseInt(m[2]||'1',10)||1));
  c[id]=qty;changed=true});
 if(changed)save(c)}catch(e){}}
const WA='967770937093';
const cart=()=>JSON.parse(localStorage.getItem('atm_cart')||'{}');
const save=c=>{localStorage.setItem('atm_cart',JSON.stringify(c));badge()};
function badge(){const n=Object.values(cart()).reduce((a,b)=>a+b,0);document.querySelectorAll('.cart-count').forEach(e=>e.textContent=n);renderCart()}
function toast(m){const t=document.getElementById('toast');if(!t)return;t.textContent=m;t.classList.add('show');setTimeout(()=>t.classList.remove('show'),2200)}
function add(id){const c=cart();c[id]=(c[id]||0)+1;save(c);toast('أُضيف إلى العربة ✅')}
function openDrawer(){document.getElementById('drawer')?.classList.add('open');document.getElementById('overlay')?.classList.add('open');renderCart()}
function closeDrawer(){document.getElementById('drawer')?.classList.remove('open');document.getElementById('overlay')?.classList.remove('open')}
document.addEventListener('keydown',e=>{if(e.key==='Escape')closeDrawer()});
function setQty(id,q){const c=cart();if(q<1)delete c[id];else c[id]=q;save(c);renderCart()}
function cartItems(){const c=cart();return Object.entries(c).map(([id,q])=>{const p=PRODUCTS.find(x=>x.id===id);return{id,q,icon:p?p.icon:'🛍️',name:p?p.name:(META_PRODUCTS[id]?META_PRODUCTS[id]+' ('+id+')':id)}})}
function renderProducts(f='الكل',q=''){const el=document.getElementById('products');if(!el)return;
 el.innerHTML=PRODUCTS.filter(p=>(f==='الكل'||p.cat===f)&&(p.name.includes(q)||p.desc.includes(q))).map(p=>`
 <article class="card"><div class="icon" aria-hidden="true">${p.icon}</div><span class="tag">${p.cat}</span><h3>${p.name}</h3><p>${p.desc}</p>
 <p class="price">السعر عند التواصل</p><div class="row">
 <button class="btn" onclick="add('${p.id}')">أضف للعربة 🛒</button>
 <button class="ghost" onclick="detail('${p.id}')">التفاصيل</button></div></article>`).join('')||'<p>لا نتائج مطابقة لبحثك.</p>'}
function detail(id){const p=PRODUCTS.find(x=>x.id===id);const d=document.getElementById('detail');
 d.innerHTML=`<div class="icon" aria-hidden="true">${p.icon}</div><span class="tag">${p.cat}</span><h2>${p.name}</h2><p>${p.desc}</p><p class="price">السعر عند التواصل</p>
 <div class="row"><button class="btn" onclick="add('${p.id}')">أضف للعربة 🛒</button><button class="ghost" onclick="document.getElementById('detail').close()">إغلاق</button></div>`;d.showModal()}
function cartHTML(items){return items.length?items.map(p=>`<div class="line"><span>${p.icon} ${p.name}</span>
 <span class="qty"><button aria-label="إنقاص الكمية" onclick="setQty('${p.id}',${p.q-1})">−</button><b>${p.q}</b><button aria-label="زيادة الكمية" onclick="setQty('${p.id}',${p.q+1})">+</button>
 <button class="del" aria-label="حذف من العربة" onclick="setQty('${p.id}',0)">حذف</button></span></div>`).join('')
 :'<p>عربتك فارغة. <a href="index.html">تصفح المنتجات</a></p>'}
function renderCart(){const items=cartItems();['cart','drawer-cart'].forEach(i=>{const el=document.getElementById(i);if(el)el.innerHTML=cartHTML(items)})}
function submitOrder(e){e.preventDefault();const items=cartItems();const err=document.getElementById('err');
 const f=new FormData(e.target);const name=(f.get('name')||'').trim(),phone=(f.get('phone')||'').trim();
 if(!items.length){if(err)err.textContent='العربة فارغة، أضف منتجاً أولاً.';return}
 if(name.length<2){if(err)err.textContent='فضلاً أدخل الاسم الكامل.';return}
 if(!/^[+0-9][0-9 ]{6,}$/.test(phone)){if(err)err.textContent='فضلاً أدخل رقم هاتف صحيحاً.';return}
 if(err)err.textContent='';
 const lines=['طلب جديد من متجر ابوتميم للهواتف الذكية','',...items.map(p=>`• ${p.name} × ${p.q}`),'',
 `الاسم: ${f.get('name')}`,`الهاتف: ${f.get('phone')}`,`العنوان: ${f.get('address')||'-'}`,
 `ملاحظات: ${f.get('notes')||'-'}`,'السعر: عند التواصل'];
 window.open(`https://wa.me/${WA}?text=${encodeURIComponent(lines.join('\n'))}`,'_blank')}
document.addEventListener('DOMContentLoaded',()=>{importMetaProducts();badge();renderProducts();renderCart();
 const s=document.getElementById('search');if(s)s.oninput=()=>renderProducts(document.querySelector('.cat.active')?.dataset.c||'الكل',s.value);
 document.querySelectorAll('.cat').forEach(b=>b.onclick=()=>{document.querySelectorAll('.cat').forEach(x=>x.classList.remove('active'));b.classList.add('active');renderProducts(b.dataset.c,s?.value||'')})});
