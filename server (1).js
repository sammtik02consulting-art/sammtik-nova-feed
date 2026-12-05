const express=require('express'),{Pool}=require('pg'),crypto=require('crypto');
const pool=new Pool({connectionString:process.env.DATABASE_URL,ssl:{rejectUnauthorized:false},max:5});
const SECRET=process.env.AUTH_SECRET||crypto.randomBytes(32).toString('hex');
const mac=p=>crypto.createHmac('sha256',SECRET).update(p).digest('base64url');
const sign=u=>{const p=Buffer.from(JSON.stringify({u,e:Date.now()+30*864e5})).toString('base64url');return p+'.'+mac(p)};
const check=t=>{try{const[p,s]=String(t).split('.');const x=mac(p);if(!s||s.length!==x.length||!crypto.timingSafeEqual(Buffer.from(s),Buffer.from(x)))return null;const o=JSON.parse(Buffer.from(p,'base64url'));return o.e>Date.now()?o.u:null}catch(e){return null}};
const hash=(pw,salt=crypto.randomBytes(16).toString('hex'))=>salt+':'+crypto.scryptSync(pw,salt,32).toString('hex');
const same=(pw,h)=>{const a=Buffer.from(hash(pw,h.split(':')[0])),b=Buffer.from(h);return a.length===b.length&&crypto.timingSafeEqual(a,b)};
const tries=new Map();
const limited=k=>{const n=Date.now(),a=(tries.get(k)||[]).filter(x=>n-x<6e5);a.push(n);tries.set(k,a);return a.length>10};

const app=express();app.set('trust proxy',1);app.use(express.json({limit:'2mb'}));
const wrap=f=>(q,r)=>f(q,r).catch(e=>{console.error(e);r.status(500).json({error:'Erreur serveur'})});
const cred=(q,r)=>{
  const email=String(q.body.email||'').trim().toLowerCase(),pw=String(q.body.password||'');
  if(limited(q.ip)){r.status(429).json({error:'Trop d’essais : réessayez dans 10 minutes.'});return null}
  if(!/^\S+@\S+\.\S+$/.test(email)||pw.length<6){r.status(400).json({error:'E-mail invalide ou mot de passe trop court (6 caractères minimum).'});return null}
  return{email,pw}};
app.post('/api/register',wrap(async(q,r)=>{const c=cred(q,r);if(!c)return;
  try{const x=await pool.query('INSERT INTO nova_users(email,pw) VALUES($1,$2) RETURNING id',[c.email,hash(c.pw)]);r.json({token:sign(x.rows[0].id)})}
  catch(e){if(e.code=='23505')return r.status(409).json({error:'Ce compte existe déjà : connectez-vous.'});throw e}}));
app.post('/api/login',wrap(async(q,r)=>{const c=cred(q,r);if(!c)return;
  const x=await pool.query('SELECT id,pw FROM nova_users WHERE email=$1',[c.email]);
  if(!x.rows[0]||!same(c.pw,x.rows[0].pw))return r.status(401).json({error:'E-mail ou mot de passe incorrect.'});
  r.json({token:sign(x.rows[0].id)})}));

const auth=(q,r,n)=>{const u=check((q.get('authorization')||'').slice(7));if(!u)return r.status(401).json({error:'Session expirée'});q.uid=u;n()};
const K=/^[\w-]{1,80}$/;
app.get('/api/docs',auth,wrap(async(q,r)=>{const x=await pool.query('SELECT k,data FROM nova_docs WHERE user_id=$1',[q.uid]);r.json(Object.fromEntries(x.rows.map(o=>[o.k,o.data])))}));
app.put('/api/docs/:k',auth,wrap(async(q,r)=>{if(!K.test(q.params.k))return r.status(400).json({error:'Clé invalide'});
  await pool.query('INSERT INTO nova_docs(user_id,k,data) VALUES($1,$2,$3) ON CONFLICT(user_id,k) DO UPDATE SET data=$3,updated_at=now()',[q.uid,q.params.k,JSON.stringify(q.body)]);r.json({ok:true})}));
app.delete('/api/docs/:k',auth,wrap(async(q,r)=>{await pool.query('DELETE FROM nova_docs WHERE user_id=$1 AND k=$2',[q.uid,q.params.k]);r.json({ok:true})}));
app.get('/health',(q,r)=>r.send('ok'));
app.use(express.static(__dirname+'/public'));

(async()=>{
  await pool.query(`CREATE TABLE IF NOT EXISTS nova_users(id serial PRIMARY KEY,email text UNIQUE NOT NULL,pw text NOT NULL,created_at timestamptz DEFAULT now());
  CREATE TABLE IF NOT EXISTS nova_docs(user_id int REFERENCES nova_users(id) ON DELETE CASCADE,k text NOT NULL,data jsonb NOT NULL,updated_at timestamptz DEFAULT now(),PRIMARY KEY(user_id,k))`);
  app.listen(process.env.PORT||3000,()=>console.log('SAMMTIK NOVA FEED prêt'));
})().catch(e=>{console.error(e);process.exit(1)});
