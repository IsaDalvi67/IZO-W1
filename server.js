require("dotenv").config();
const express=require("express"), helmet=require("helmet"), cors=require("cors"), rateLimit=require("express-rate-limit");
const bcrypt=require("bcryptjs"), Database=require("better-sqlite3"), crypto=require("crypto"), path=require("path");
const app=express(), db=new Database(path.join(__dirname,"w1.sqlite"));
const PORT=process.env.PORT||3101, ADMIN=process.env.ADMIN_KEY||"";
const W1=process.env.W1_PUBLIC_URL||`http://localhost:${PORT}`, W2=process.env.W2_PUBLIC_URL||"http://localhost:3102";
db.pragma("journal_mode=WAL");
db.exec(`CREATE TABLE IF NOT EXISTS requests(id INTEGER PRIMARY KEY AUTOINCREMENT,username TEXT UNIQUE COLLATE NOCASE,email TEXT NOT NULL,otp_hash TEXT,otp_exp INTEGER,password_hash TEXT,status TEXT NOT NULL DEFAULT 'pending_review',created_at INTEGER NOT NULL);`);
app.use(helmet({contentSecurityPolicy:false}));
app.use(cors({origin:[W1,W2],credentials:false}));
app.use(express.json({limit:"20kb"}));
app.use("/api",rateLimit({windowMs:60000,limit:50}));
app.use(express.static(path.join(__dirname,"public")));
const clean=x=>String(x||"").trim(), now=()=>Date.now();
function staff(req,res,next){if(!ADMIN||req.get("x-izo-admin-key")!==ADMIN)return res.status(401).json({error:"Staff access denied"});next();}
app.get("/api/health",(q,s)=>s.json({ok:true,service:"I.Z.O Website 1"}));
app.post("/api/register", (req,res)=>{
 const u=clean(req.body.username),e=clean(req.body.email).toLowerCase();
 if(!/^[A-Za-z0-9_.-]{3,24}$/.test(u))return res.status(400).json({error:"Username must be 3–24 characters."});
 if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e))return res.status(400).json({error:"Enter a valid email."});
 try{db.prepare("INSERT INTO requests(username,email,created_at) VALUES(?,?,?)").run(u,e,now());res.json({ok:true,message:"Request submitted for I.Z.O review."});}
 catch{return res.status(409).json({error:"Username already requested."});}
});
app.post("/api/verify-otp",async(req,res)=>{
 const u=clean(req.body.username),otp=clean(req.body.otp),pw=String(req.body.password||"");
 const r=db.prepare("SELECT * FROM requests WHERE username=? COLLATE NOCASE").get(u);
 if(!r||r.status!=="otp_issued"||!r.otp_hash)return res.status(400).json({error:"No active OTP request."});
 if(now()>r.otp_exp)return res.status(400).json({error:"OTP expired. Contact I.Z.O staff."});
 if(!/^\d{6,8}$/.test(otp)||!(await bcrypt.compare(otp,r.otp_hash)))return res.status(400).json({error:"Incorrect OTP."});
 if(pw.length<8)return res.status(400).json({error:"Password must be at least 8 characters."});
 const ph=await bcrypt.hash(pw,12);
 db.prepare("UPDATE requests SET password_hash=?,otp_hash=NULL,otp_exp=NULL,status='awaiting_transfer' WHERE id=?").run(ph,r.id);
 res.json({ok:true,message:"Your account is in for verification. Visit #verified-accounts to check its status."});
});
app.get("/api/status/:username",(req,res)=>{
 const r=db.prepare("SELECT status FROM requests WHERE username=? COLLATE NOCASE").get(clean(req.params.username));
 res.json({status:r?r.status:"not_found"});
});
app.get("/api/staff/requests",staff,(req,res)=>res.json(db.prepare("SELECT id,username,email,status,created_at FROM requests ORDER BY created_at DESC").all()));
app.post("/api/staff/issue-otp",staff,async(req,res)=>{
 const id=Number(req.body.id),otp=clean(req.body.otp);
 if(!Number.isInteger(id)||!/^\d{6,8}$/.test(otp))return res.status(400).json({error:"Enter a 6–8 digit OTP."});
 const r=db.prepare("SELECT id FROM requests WHERE id=?").get(id);if(!r)return res.status(404).json({error:"Request not found."});
 db.prepare("UPDATE requests SET otp_hash=?,otp_exp=?,status='otp_issued' WHERE id=?").run(await bcrypt.hash(otp,10),now()+3600000,id);
 res.json({ok:true,message:"OTP saved for one hour. Email it to the applicant."});
});
app.post("/api/staff/mark-verified",staff,(req,res)=>{
 const u=clean(req.body.username);
 const r=db.prepare("SELECT id FROM requests WHERE username=? COLLATE NOCASE").get(u);
 if(!r)return res.status(404).json({error:"Request not found on Website 1."});
 db.prepare("UPDATE requests SET status='verified' WHERE id=?").run(r.id);
 res.json({ok:true});
});
app.get("/api/staff/export/:id",staff,(req,res)=>{
 const r=db.prepare("SELECT username,email,password_hash,status FROM requests WHERE id=?").get(Number(req.params.id));
 if(!r||r.status!=="awaiting_transfer")return res.status(404).json({error:"No OTP-verified request ready to transfer."});
 res.json({format:"IZO_ACCOUNT_IMPORT_V1",username:r.username,email:r.email,password_hash:r.password_hash});
});
app.get("*",(req,res)=>res.sendFile(path.join(__dirname,"public","index.html")));
app.listen(PORT,()=>console.log(`W1 running on ${PORT}. Staff console: /staff.html`));