const $=s=>document.querySelector(s), api=(p,b)=>fetch((IZO_CONFIG.W1_API_BASE||"")+p,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(b)}).then(async r=>{let d=await r.json();if(!r.ok)throw Error(d.error||"Request failed");return d});
function msg(id,t,ok=false){const e=$(id);e.textContent=t;e.className=ok?"ok":"err";}
$("#signin").href=IZO_CONFIG.W2_LOGIN_URL;
$("#create").onsubmit=async e=>{e.preventDefault();let f=new FormData(e.target);try{let d=await api("/api/register",{username:f.get("username"),email:f.get("email")});msg("#createMsg",d.message,true);e.target.reset()}catch(x){msg("#createMsg",x.message)}};
$("#verify").onsubmit=async e=>{e.preventDefault();let f=new FormData(e.target);try{let d=await api("/api/verify-otp",{username:f.get("username"),otp:f.get("otp"),password:f.get("password")});msg("#verifyMsg",d.message,true);e.target.reset()}catch(x){msg("#verifyMsg",x.message)}};
$("#status").onsubmit=async e=>{e.preventDefault();let f=new FormData(e.target);try{let r=await fetch((IZO_CONFIG.W1_API_BASE||"")+"/api/status/"+encodeURIComponent(f.get("username")));let d=await r.json();let t={pending_review:"Waiting for I.Z.O review.",otp_issued:"OTP issued. Check your email.",awaiting_transfer:"OTP verified. Waiting for final I.Z.O verification.",verified:"Your I.Z.O account is verified.",not_found:"No request found."};msg("#statusMsg",t[d.status]||"Status unavailable.",d.status==="verified")}catch(x){msg("#statusMsg",x.message)}};
(async()=>{
 const params=new URLSearchParams(location.search),ticket=params.get("izo_ticket");
 if(!ticket)return;
 try{
  const r=await fetch((IZO_CONFIG.W2_API_BASE||"")+"/api/consume-ticket",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({ticket})});
  const d=await r.json();if(!r.ok)throw Error(d.error||"Could not confirm sign-in.");
  $("#approvedName").textContent="Welcome, "+d.username+".";
  $("#approved").classList.remove("hide");
  history.replaceState({}, "", "/#approved");
 }catch(e){msg("#statusMsg",e.message);}
})();