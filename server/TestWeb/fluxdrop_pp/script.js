const API_HTTPS=`https://${window.location.hostname}`,API_HTTP=`http://${window.location.hostname}`,SCRIPT_VERSION_RAW="v-456c4393",SCRIPT_VERSION=SCRIPT_VERSION_RAW.replace(/^(?:fluxdrop-)?(?:v-)?/,"");let API_BASE_URL=window.location.protocol==="https:"?API_HTTPS:API_HTTP;function encodePath(e){return e==="/"?"/":e.split("/").map(encodeURIComponent).join("/")}function escapeHtmlAttr(e){return e.replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;").replace(/'/g,"&#39;")}function safeJs(e){return JSON.stringify(e).replace(/'/g,"\\'")}async function fetchWithFallback(e,n){let o=null;n&&n.body instanceof ArrayBuffer&&(o=n.body.slice(0));try{return await fetch(e,n)}catch(i){if(console.warn("Fetch failed:",i),window.location.protocol==="http:")try{API_BASE_URL=API_HTTP;const c=e.replace(API_HTTPS,API_HTTP),s=o?{...n,body:o}:n;return await fetch(c,s)}catch(c){throw c}throw i}}"serviceWorker"in navigator&&navigator.serviceWorker.addEventListener("message",e=>{e.data&&e.data.type==="SW_UPDATED"&&_showUpdateBanner()});function _showUpdateBanner(){if(document.getElementById("fd-update-banner"))return;const e=document.createElement("div");e.id="fd-update-banner",e.setAttribute("role","status"),e.style.cssText=["position:fixed","bottom:1rem","left:50%","transform:translateX(-50%)","background:#1e40af","color:#fff","padding:0.6rem 1.2rem","border-radius:0.75rem","font-size:0.9rem","z-index:99999","display:flex","align-items:center","gap:0.75rem","box-shadow:0 4px 12px rgba(0,0,0,0.25)"].join(";"),e.innerHTML=`
        <span>🔄 A new version of FluxDrop is available.</span>
        <button onclick="_fdHardReload()" style="
            background:#fff;color:#1e40af;border:none;border-radius:0.5rem;
            padding:0.3rem 0.8rem;font-weight:600;cursor:pointer;">
            Reload
        </button>
        <button onclick="this.parentElement.remove()" style="
            background:none;border:none;color:#fff;cursor:pointer;font-size:1.1rem;">
            ✕
        </button>`,document.body.appendChild(e)}async function _fdHardReload(){try{"serviceWorker"in navigator&&navigator.serviceWorker.controller&&await new Promise(e=>{const n=new MessageChannel;n.port1.onmessage=e,navigator.serviceWorker.controller.postMessage({type:"SKIP_AND_CLEAR"},[n.port2]),setTimeout(e,5e3)})}catch{}try{sessionStorage.setItem("fd_just_updated","1")}catch{}location.reload()}const appRoot=document.getElementById("app-root"),authControls=document.getElementById("auth-controls");(function(){if(!appRoot||!document.getElementById("fd-boot-loading"))return;const n=new MutationObserver(()=>{const o=document.getElementById("fd-boot-loading");if(!o){n.disconnect();return}for(const i of appRoot.children)if(i!==o){o.remove(),n.disconnect();return}});n.observe(appRoot,{childList:!0})})();let authToken=localStorage.getItem("fluxdrop_token"),currentUsername=localStorage.getItem("fluxdrop_username"),isAdmin=localStorage.getItem("fluxdrop_is_admin")==="1",_canPublish=null;function _syncLangToServer(){const e=window.FDi18n&&window.FDi18n.lang;!e||!authToken||localStorage.getItem("fluxdrop_lang_synced")!==e&&apiCall("/api/v1/me","PATCH",{lang:e}).then(()=>localStorage.setItem("fluxdrop_lang_synced",e)).catch(()=>{})}document.addEventListener("fd-locale-change",_syncLangToServer),window.addEventListener("load",()=>setTimeout(_syncLangToServer,3e3));let currentPath="/",_lastKnownRetentionDays=30,_lastUploadBatchCount=0,_mobileUploadPending=!1;const _APP_BASE=(()=>{let e=window.location.pathname.replace(/\/index\.html$/,"").replace(/\/files(\/.*)?$/,"");return e.endsWith("/")?e.slice(0,-1):e})();function navigateTo(e){if(e===currentPath)return;window._fdKeepSelectionOnNav||(_selectedPaths.clear(),_lastClickedPath=null,_updateSelBar()),currentPath=e;const n=_APP_BASE+"/files"+(e==="/"?"":encodePath(e));history.pushState({fdPath:e},"",n),loadDirectory(e)}function _resetBrowsePath(){currentPath="/",_selectedPaths.clear(),_lastClickedPath=null,location.pathname.startsWith(_APP_BASE+"/files/")&&history.replaceState({fdPath:"/"},"",_APP_BASE+"/files")}function _syncUrlToPath(e){const n=_APP_BASE+"/files"+(e==="/"?"":encodePath(e));history.replaceState({fdPath:e},"",n)}window.addEventListener("popstate",e=>{const n=e.state&&e.state.fdPath?e.state.fdPath:"/";n!==currentPath&&!window._fdKeepSelectionOnNav&&(_selectedPaths.clear(),_lastClickedPath=null,_updateSelBar()),currentPath=n,loadDirectory(n)});let currentSort=(()=>{try{return JSON.parse(localStorage.getItem("fluxdrop_sort"))||{key:"name",dir:"asc"}}catch{return{key:"name",dir:"asc"}}})(),sortFoldersMixed=(()=>{try{return JSON.parse(localStorage.getItem("fluxdrop_sort_mixed"))||!1}catch{return!1}})();function withMinDelay(e,n=1e3){const o=Date.now();return e.then(i=>{const c=Date.now()-o,s=Math.max(0,n-c);return s===0?i:new Promise(a=>setTimeout(()=>a(i),s))},i=>{const c=Date.now()-o,s=Math.max(0,n-c);if(s===0)throw i;return new Promise((a,l)=>setTimeout(()=>l(i),s))})}function _loadingHtml(e="24px"){if(!document.getElementById("fd-spin-style")){const n=document.createElement("style");n.id="fd-spin-style",n.textContent="@keyframes fd-spin{to{transform:rotate(360deg)}}",document.head.appendChild(n)}return`<div style="display:flex;align-items:center;justify-content:center;gap:10px;padding:${e};color:#94a3b8;font-size:14px"><span style="width:18px;height:18px;border:2px solid #cbd5e1;border-top-color:#3b82f6;border-radius:50%;animation:fd-spin .7s linear infinite;flex-shrink:0"></span>${escapeHtml(t("loading"))}</div>`}function showSpinnerOverlay(e="Loading…",n={}){const o=n.minMs!=null?n.minMs:1e3,i=n.id||"fd-spinner-"+Date.now(),c=document.createElement("div");if(c.id=i,c.setAttribute("role","status"),c.style.cssText=["position:fixed;top:0;left:0;width:100%;height:100%;z-index:10400","background:rgba(15,23,42,.55);display:flex;align-items:center;justify-content:center","animation:fd-fade-in .15s ease"].join(";"),c.innerHTML='<div class="fd-modal-panel-in" style="background:#1e293b;border-radius:1rem;padding:2rem 2.5rem;display:flex;flex-direction:column;align-items:center;gap:1rem;box-shadow:0 16px 48px rgba(0,0,0,.5);min-width:180px;text-align:center"><div style="width:44px;height:44px;border-radius:50%;border:4px solid #334155;border-top-color:#3b82f6;animation:fd-spin .7s linear infinite"></div><div style="color:#e2e8f0;font-size:.93rem;font-weight:500">'+escapeHtml(e)+"</div></div>",!document.getElementById("fd-spin-style")){const a=document.createElement("style");a.id="fd-spin-style",a.textContent="@keyframes fd-spin{to{transform:rotate(360deg)}}",document.head.appendChild(a)}document.body.appendChild(c);const s=Date.now();return function(){const l=Math.max(0,o-(Date.now()-s)),r=function(){const p=document.getElementById(i);p&&window.fdCloseOverlay(p)};l<=0?r():setTimeout(r,l)}}function _fdRaiseOverlay(e){let n=0;document.querySelectorAll(".modal-overlay").forEach(i=>{if(i===e||i.classList.contains("hidden"))return;const c=parseInt(getComputedStyle(i).zIndex,10);c>n&&(n=c)}),e.style.zIndex="";const o=parseInt(getComputedStyle(e).zIndex,10)||0;n>=o&&(e.style.zIndex=String(n+1))}function showModal(e){const n=document.getElementById(e);n.classList.remove("hidden","fd-overlay-closing"),delete n.dataset.fdClosing,_fdRaiseOverlay(n);const o=n.querySelector(".modal-content");o&&o.classList.remove("fd-panel-closing")}function hideModal(e){const n=document.getElementById(e);if(!n||n.classList.contains("hidden")||n.dataset.fdClosing){_detachModalKeys();return}_detachModalKeys(),n.dataset.fdClosing="1",n.classList.add("fd-overlay-closing");const o=n.querySelector(".modal-content");o&&o.classList.add("fd-panel-closing");let i=!1;const c=()=>{i||(i=!0,n.classList.remove("fd-overlay-closing"),o&&o.classList.remove("fd-panel-closing"),delete n.dataset.fdClosing,n.classList.add("hidden"))};n.addEventListener("animationend",c,{once:!0}),setTimeout(c,200)}let _modalKeyHandler=null;function _attachModalKeys(e,n){_detachModalKeys(),_modalKeyHandler=o=>{o.key==="Enter"?(o.preventDefault(),o.stopPropagation(),_detachModalKeys(),e&&e()):o.key==="Escape"&&(o.preventDefault(),o.stopPropagation(),_detachModalKeys(),n&&n())},document.addEventListener("keydown",_modalKeyHandler,!0)}function _detachModalKeys(){_modalKeyHandler&&(document.removeEventListener("keydown",_modalKeyHandler,!0),_modalKeyHandler=null)}function stripInternalPrefix(e){return e.replace(/^\/FluxDrop\/\d+\//,"/")}const _AVATAR_VERSION_KEY="fd-avatar-v";function _avatarUrl(e){const n=e||localStorage.getItem("fluxdrop_user_id")||"0",o=localStorage.getItem(_AVATAR_VERSION_KEY)||"0";return`${API_BASE_URL}/api/v1/avatar/${encodeURIComponent(n)}?v=${o}`}function _bumpAvatarVersion(){localStorage.setItem(_AVATAR_VERSION_KEY,String(Date.now()))}function escapeHtml(e){return String(e).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;")}function showMessage(e,n,o=!1){document.getElementById("message-modal-title").textContent=e;const i=document.getElementById("message-modal-content");o?i.innerHTML=n:i.textContent=n,showModal("message-modal"),_attachModalKeys(()=>hideModal("message-modal"),()=>hideModal("message-modal"))}function _getToastStack(){let e=document.getElementById("fd-toast-stack");return e||(e=document.createElement("div"),e.id="fd-toast-stack",e.setAttribute("role","status"),e.className="fd-toast-stack",document.body.appendChild(e)),e}function showToast(e,n={}){const{type:o="success",duration:i=3200,sticky:c=!1,actions:s=[]}=n,a=_getToastStack(),l=document.createElement("div");l.className=`fd-toast fd-toast-${o} fd-tray-in`;const r=o==="progress"?'<span class="fd-toast-spinner"></span>':`<span class="fd-toast-icon">${o==="error"?"⚠":o==="info"?"ℹ":"✓"}</span>`,p=s.length?`<span class="fd-toast-actions">${s.map((u,m)=>`<button type="button" class="fd-toast-action" data-fd-action-idx="${m}">${u.label}</button>`).join("")}</span>`:"";l.innerHTML=`${r}<span class="fd-toast-msg"></span>${p}`,l.querySelector(".fd-toast-msg").textContent=e,a.appendChild(l);let f=!1;const d=()=>{f||!l.isConnected||(f=!0,l.classList.remove("fd-tray-in"),l.classList.add("fd-tray-closing"),l.addEventListener("animationend",()=>l.remove(),{once:!0}))};return s.forEach((u,m)=>{const g=l.querySelector(`[data-fd-action-idx="${m}"]`);g&&g.addEventListener("click",b=>{b.stopPropagation(),u.onClick(d)})}),l.addEventListener("click",d),c||setTimeout(d,i),{dismiss:d,setMessage(u){const m=l.querySelector(".fd-toast-msg");m&&(m.textContent=u)}}}function showPromptModal({title:e,label:n="",placeholder:o="",defaultValue:i="",confirmLabel:c=t("ok"),cancelLabel:s=t("cancel")}={}){return new Promise(a=>{const l=document.createElement("div");l.className="modal-overlay",l.innerHTML=`
            <div class="modal-content" style="max-width:380px">
                <h3 style="font-size:1.15rem;font-weight:700;margin-bottom:.75rem;color:#1e293b"></h3>
                ${n?'<label style="display:block;font-size:13px;color:#64748b;margin-bottom:6px"></label>':""}
                <input type="text" id="fd-prompt-input"
                       style="width:100%;padding:9px 12px;border:1px solid #cbd5e1;border-radius:8px;
                              font-size:14px;margin-bottom:1.1rem;box-sizing:border-box"
                       autocomplete="off" spellcheck="false">
                <div style="display:flex;gap:8px;justify-content:flex-end">
                    <button id="fd-prompt-cancel" class="btn" style="background:#6b7280"></button>
                    <button id="fd-prompt-ok" class="btn"></button>
                </div>
            </div>
        `,l.querySelector("h3").textContent=e||"",n&&(l.querySelector("label").textContent=n);const r=l.querySelector("#fd-prompt-input");r.setAttribute("aria-label",n||e||""),r.value=i,r.placeholder=o,l.querySelector("#fd-prompt-cancel").textContent=s,l.querySelector("#fd-prompt-ok").textContent=c,document.body.appendChild(l),_fdRaiseOverlay(l);let p=!1;function f(d){p||(p=!0,_detachModalKeys(),window.fdCloseOverlay(l),a(d))}l.querySelector("#fd-prompt-ok").addEventListener("click",()=>f(r.value.trim()||null)),l.querySelector("#fd-prompt-cancel").addEventListener("click",()=>f(null)),l.addEventListener("click",d=>{d.target===l&&f(null)}),_attachModalKeys(()=>f(r.value.trim()||null),()=>f(null)),r.focus(),r.select()})}function showConfirmModal({title:e,message:n="",confirmLabel:o=t("yes"),cancelLabel:i=t("no"),danger:c=!0}={}){return new Promise(s=>{const a=document.createElement("div");a.className="modal-overlay",a.innerHTML=`
            <div class="modal-content text-center" style="max-width:380px">
                <h3 style="font-size:1.15rem;font-weight:700;margin-bottom:.6rem;color:#1e293b"></h3>
                <p style="color:#64748b;font-size:13.5px;line-height:1.55;margin-bottom:1.25rem;white-space:pre-line"></p>
                <div style="display:flex;gap:8px;justify-content:center">
                    <button id="fd-confirm-no" class="btn" style="background:#6b7280"></button>
                    <button id="fd-confirm-yes" class="btn"></button>
                </div>
            </div>
        `,a.querySelector("h3").textContent=e||"",a.querySelector("p").textContent=n;const l=a.querySelector("#fd-confirm-no"),r=a.querySelector("#fd-confirm-yes");l.textContent=i,r.textContent=o,c&&(r.style.background="#dc2626"),document.body.appendChild(a),_fdRaiseOverlay(a);let p=!1;function f(d){p||(p=!0,_detachModalKeys(),window.fdCloseOverlay(a),s(d))}r.addEventListener("click",()=>f(!0)),l.addEventListener("click",()=>f(!1)),a.addEventListener("click",d=>{d.target===a&&f(!1)}),_attachModalKeys(()=>f(!0),()=>f(!1)),r.focus()})}function _startCopyJobTracking(e,n){const i=Math.ceil(2400);let c=0,s=!1,a=!1;const l=showToast(t("copy_progress",{name:n}),{type:"progress",sticky:!0,actions:[{label:t("cancel"),onClick:async()=>{if(!a){a=!0,l.setMessage(t("copy_cancelling",{name:n}));try{await apiCall(`/api/v1/copy/cancel/${e}`,"POST")}catch(p){logging_warn("copy cancel request failed",p)}}}},{label:t("toast_hide"),onClick:p=>{s=!0,p()}}]}),r=async()=>{if(!s){c++;try{const p=await apiCall(`/api/v1/copy/status/${e}`,"GET");if(p.status==="done"){l.dismiss(),showToast(t("copy_done",{name:n})),loadDirectory(currentPath);return}if(p.status==="cancelled"){l.dismiss(),showToast(`Copy of "${n}" cancelled`,{type:"info"});return}if(p.status==="error"){l.dismiss(),showToast(`Copy of "${n}" failed: ${p.error_msg||"unknown error"}`,{type:"error",duration:6e3});return}}catch(p){logging_warn("copy job poll failed, retrying",p)}s||(c<i?setTimeout(r,1500):(l.dismiss(),showToast(`Copy of "${n}" is taking unusually long — check manually`,{type:"info",duration:6e3})))}};setTimeout(r,1500)}async function apiCall(e,n="GET",o=null,i=!0){const c=new Headers({"Content-Type":"application/json"});if(i){if(!authToken)throw new Error("Authentication token not found.");c.set("Authorization",`Bearer ${authToken}`)}const s={method:n,headers:c};o&&(s.body=JSON.stringify(o));try{const a=await fetchWithFallback(`${API_BASE_URL}${e}`,s),l=await a.json();if(!a.ok){if(a.status===401&&i)throw authToken=null,currentUsername=null,localStorage.removeItem("fluxdrop_token"),localStorage.removeItem("fluxdrop_username"),localStorage.removeItem("fluxdrop_user_id"),renderApp("login"),showMessage(t("session_expired"),t("session_expired_msg")),new Error("SESSION_EXPIRED");const r=new Error(l.error||`HTTP error! status: ${a.status}`);throw r.code=l.code,r.data=l,r}return l}catch(a){throw a.message!=="SESSION_EXPIRED"&&console.error("API Call Error:",a),a}}function getTrayDismissDelay(){const e=parseInt(localStorage.getItem("fluxdrop_tray_dismiss_ms")||"0",10);return isNaN(e)?0:e}function _requestNotificationPermission(){"Notification"in window&&Notification.permission==="default"&&Notification.requestPermission()}const _ulRun={active:0,ok:0,fail:0};function _uploadRunStart(){_ulRun.active++,window.addEventListener("beforeunload",windowLock)}function _uploadRunEnd(e=0,n=0){if(_ulRun.ok+=e,_ulRun.fail+=n,--_ulRun.active>0)return;_ulRun.active=0;const{ok:o,fail:i}=_ulRun;_ulRun.ok=_ulRun.fail=0,window.removeEventListener("beforeunload",windowLock),o+i>0?_notifyUploadDone(o,i):_conflictBatchChoice=null}function _notifyUploadDone(e,n=0){if(_conflictBatchChoice=null,!("Notification"in window)||Notification.permission!=="granted"||document.hasFocus())return;let o,i;n>0&&e===0?(o="FluxDrop — "+t("upload_failed"),i=t("notify_upload_all_failed",{n})):n>0?(o="FluxDrop — "+t("notify_upload_partial_title"),i=t("notify_upload_partial",{ok:e,failed:n})):(o="FluxDrop — "+t("notify_upload_done_title"),i=t("notify_upload_done",{n:e})),new Notification(o,{body:i,icon:"/fluxdrop_pp/icon-128.png",tag:"fluxdrop-upload-done"})}function renderAuthControls(){authToken?(authControls.innerHTML=`
            <div class="flex items-center gap-2" style="min-width:0">
                <span class="font-medium text-blue-900 fd-welcome-text"
                      style="white-space:nowrap;overflow:hidden;text-overflow:ellipsis;
                             max-width:min(220px,40vw);font-size:14px"
                      title="${escapeHtmlAttr(currentUsername)}">
                    ${t("welcome_text")} ${escapeHtml(currentUsername)}!
                </span>
                <button id="profile-btn" title="Profile & Settings"
                    style="width:36px;height:36px;border-radius:50%;background:#2563eb;border:2px solid #93c5fd;
                            color:white;font-size:16px;cursor:pointer;display:flex;align-items:center;justify-content:center;
                            flex-shrink:0;transition:background .2s;overflow:hidden;padding:0"
                    onmouseenter="this.style.background='#2563eb'" onmouseleave="this.style.background='#3b82f6'">
                    <img id="header-avatar"
                         src="${_avatarUrl()}"
                         style="width:36px;height:36px;border-radius:50%;object-fit:cover;display:block"
                         onerror="this.style.display='none';this.nextElementSibling.style.display='flex'"
                         alt="">
                    <span id="header-avatar-fallback"
                          style="display:none;width:100%;height:100%;align-items:center;justify-content:center;font-size:16px">👤</span>
                </button>
            </div>
        `,document.getElementById("profile-btn").addEventListener("click",openProfileMenu)):(authControls.innerHTML=`
            <div class="flex items-center gap-4">
                <button id="show-login-btn" class="btn text-sm">${t("login")}</button>
                <button id="show-register-btn" class="btn bg-green-700 hover:bg-green-800 text-sm">${t("register")}</button>
            </div>
        `,document.getElementById("show-login-btn").addEventListener("click",()=>renderApp("login")),document.getElementById("show-register-btn").addEventListener("click",()=>renderApp("register")))}let _renderAppBusy=!1;async function renderApp(e=null){if(!_renderAppBusy){_renderAppBusy=!0;try{if(renderAuthControls(),!authToken){e==="register"?renderRegisterView():e==="login"?renderLoginView():renderLandingView();return}if(!localStorage.getItem("fluxdrop_user_id"))try{const n=await apiCall("/api/v1/me");if(n&&n.id){localStorage.setItem("fluxdrop_user_id",String(n.id));const o=document.getElementById("header-avatar");o&&(o.src=_avatarUrl())}}catch{}_requestNotificationPermission(),checkAndShowPolicies(()=>renderFileBrowserView())}finally{_renderAppBusy=!1}}}function renderLandingView(){appRoot.dataset.fdLanding="1",appRoot.innerHTML=`
        <div style="display:flex;flex-direction:column;gap:2rem;animation:fd-fade-in-up .35s ease both">

            <!-- Hero -->
            <div class="card" style="text-align:center;padding:3rem 2rem">
                <img src="/fluxdrop_pp/icon-72.webp" srcset="/fluxdrop_pp/icon-72.webp 1x, /fluxdrop_pp/icon-128.webp 2x" width="72" height="72" style="width:72px;height:72px;margin:0 auto 1rem" alt="FluxDrop">
                <h2 style="font-size:2.2rem;font-weight:800;color:#1e40af;margin-bottom:.75rem">
                    ${t("home_slogan")}
                </h2>
                <p style="font-size:1.1rem;color:#475569;max-width:560px;margin:0 auto 2rem;line-height:1.7">
                    ${t("home_slogan_desc1")}
                    ${t("home_slogan_desc2")}
                </p>
                <div style="display:flex;gap:1rem;justify-content:center;flex-wrap:wrap">
                    <button class="btn" style="font-size:1rem;padding:0.85rem 2rem"
                            onclick="renderApp('login')">${t("login")}</button>
                    <button class="btn" style="font-size:1rem;padding:0.85rem 2rem;background:#15803d"
                            onclick="renderApp('register')">${t("home_create_account")}</button>
                </div>
            </div>

            <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:1.25rem">
                ${[["📁",t("home_card_lable1"),t("home_card_desc1")],["🔗",t("home_card_lable2"),t("home_card_desc2")],["👁",t("home_card_lable3"),t("home_card_desc3")],["⚡",t("home_card_lable4"),t("home_card_desc4")],["🗑",t("home_card_lable5"),t("home_card_desc5")],["🔒",t("home_card_lable6"),t("home_card_desc6")],["👆",t("home_card_lable7_hold"),t("home_card_desc7_hold")]].map(([e,n,o])=>`
                    <div class="card" style="padding:1.5rem">
                        <div style="font-size:2rem;margin-bottom:.5rem">${e}</div>
                        <h3 style="font-weight:700;color:#1e40af;margin-bottom:.4rem">${n}</h3>
                        <p style="color:#64748b;font-size:.92rem;line-height:1.6">${o}</p>
                    </div>
                `).join("")}
            </div>

            <!-- How it works -->
            <div class="card" style="padding:2rem">
                <h3 style="font-size:1.4rem;font-weight:700;color:#1e40af;margin-bottom:1.25rem;text-align:center">
                    ${t("home_card_lable_desc")}
                </h3>
                <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:1rem;text-align:center">
                    ${[["1",t("home_card_lable7"),t("home_card_desc7")],["2",t("home_card_lable8"),t("home_card_desc8")],["3",t("home_card_lable9"),t("home_card_desc9")],["4",t("home_card_lable10"),t("home_card_desc10")]].map(([e,n,o])=>`
                        <div>
                            <div style="width:40px;height:40px;border-radius:50%;background:#dbeafe;color:#1d4ed8;
                                        font-weight:800;font-size:1.1rem;display:flex;align-items:center;
                                        justify-content:center;margin:0 auto .6rem">${e}</div>
                            <div style="font-weight:600;color:#1e293b;margin-bottom:.25rem">${n}</div>
                            <div style="font-size:.88rem;color:#64748b">${o}</div>
                        </div>
                    `).join("")}
                </div>
            </div>

            <!-- Footer links -->
            <div style="text-align:center;padding-bottom:1rem;font-size:.85rem;color:#475569">
                <button onclick="showPolicyModal('tos')"
                    style="background:none;border:none;color:inherit;cursor:pointer;text-decoration:underline;font-size:.85rem">
                    ${t("footer_tos")}</button>
                &nbsp;·&nbsp;
                <button onclick="showPolicyModal('pp')"
                    style="background:none;border:none;color:inherit;cursor:pointer;text-decoration:underline;font-size:.85rem">
                    ${t("footer_pp")}</button>
            </div>
        </div>
    `}const POLICY_LABELS={tos:"Terms of Service",pp:"Privacy Policy"},_policyLabel=e=>e==="tos"?t("tos"):e==="pp"?t("footer_pp"):e.toUpperCase();let _policyLang=localStorage.getItem("fluxdrop_policy_lang")||"eng",_versionsCache=null;async function _fetchVersions(){if(_versionsCache)return _versionsCache;try{const e=await fetch("./policies/versions.json",{cache:"no-cache"});e.ok&&(_versionsCache=await e.json())}catch{}return _versionsCache||{}}function _policyUrl(e,n,o){return`./policies/${e==="tos"?"TOS":"PP"}/${n}/v${o}.md`}function _langSelectorHtml(e,n,o,i){if(e.length<=1)return"";const c=e.map(s=>{const a=n&&n[s]||s;return`<option value="${s}"${s===o?" selected":""}>${a}</option>`}).join("");return`<select id="${i}" aria-label="${escapeHtmlAttr(t("language"))}"
        style="font-size:.8rem;padding:3px 6px;border-radius:6px;border:1px solid #cbd5e1;
               color:#475569;background:#f8fafc;cursor:pointer;margin-left:.5rem">
        ${c}
    </select>`}async function showPolicyModal(e){const n=_policyLabel(e),o=await _fetchVersions(),i=o.languages||{},c=o[e]||{},s=Object.keys(c).length?Object.keys(c):["eng"];let a=s.includes(_policyLang)?_policyLang:s[0],l=c[a]||"0.0.0";const r=_policyUrl(e,a,l),p=document.createElement("div");p.setAttribute("role","dialog"),p.setAttribute("aria-modal","true"),p.setAttribute("aria-label",n),p.style.cssText=["position:fixed;top:0;left:0;width:100%;height:100%;z-index:10000","background:rgba(0,0,0,.55);display:flex;align-items:center;justify-content:center;padding:1rem","animation:fd-fade-in .18s ease"].join(";"),p.innerHTML=`
        <div class="fd-modal-panel-in" style="background:#fff;border-radius:1rem;width:100%;max-width:720px;
                    max-height:88vh;display:flex;flex-direction:column;overflow:hidden;
                    box-shadow:0 24px 48px rgba(0,0,0,.3)">
            <div style="padding:1.25rem 1.5rem;border-bottom:1px solid #e2e8f0;
                        display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:.5rem">
                <div style="display:flex;align-items:center;flex-wrap:wrap;gap:.4rem">
                    <h2 style="font-size:1.15rem;font-weight:700;color:#1e40af;margin:0">
                        ${n}
                    </h2>
                    <span id="pm-ver-wrap"><span style="font-size:.8rem;color:#94a3b8;font-weight:400">v${l}</span></span>
                    ${_langSelectorHtml(s,i,a,"pm-lang")}
                </div>
                <button id="pm-close" style="background:none;border:none;font-size:1.4rem;
                        cursor:pointer;color:#64748b;line-height:1">✕</button>
            </div>
            <div id="pm-body" class="fd-md-body" data-fd-notranslate style="padding:1.5rem;overflow-y:auto;flex:1;
                                     font-size:.93rem;line-height:1.7;color:#1e293b">
                ${_loadingHtml("2rem")}
            </div>
        </div>`,document.body.appendChild(p);const f=x=>{x.key==="Escape"&&(x.stopPropagation(),d())};function d(){document.removeEventListener("keydown",f,!0),window.fdCloseOverlay(p)}document.addEventListener("keydown",f,!0),p.querySelector("#pm-close").addEventListener("click",d),p.addEventListener("click",x=>{x.target===p&&d()});const u=await _fetchPolicyHistory();function m(x,w){const y=p.querySelector("#pm-ver-wrap"),k=c[x]||"0.0.0",h=((u[e]||{})[x]||[]).slice();if(h.includes(k)||h.unshift(k),h.length<=1){y.innerHTML=`<span style="font-size:.8rem;color:#94a3b8;font-weight:400">v${escapeHtml(k)}</span>`;return}y.innerHTML=`<select id="pm-ver" title="${escapeHtmlAttr(t("policy_version_label"))}" aria-label="${escapeHtmlAttr(t("policy_version_label"))}"
            style="font-size:.8rem;padding:3px 6px;border-radius:6px;border:1px solid #cbd5e1;
                   color:#475569;background:#f8fafc;cursor:pointer">
            ${h.map(v=>`<option value="${escapeHtmlAttr(v)}"${v===w?" selected":""}>v${escapeHtml(v)}${v===k?" · "+escapeHtml(t("policy_version_current")):""}</option>`).join("")}
        </select>`,y.querySelector("#pm-ver").addEventListener("change",v=>g(x,v.target.value))}async function g(x,w){const y=c[x]||"0.0.0";w=w||y,m(x,w);const k=p.querySelector("#pm-body");k.innerHTML=_loadingHtml("2rem");try{const h=await fetch(_policyUrl(e,x,w),{cache:"no-cache"});if(!h.ok)throw new Error(`HTTP ${h.status}`);const v=await h.text();let _;try{await _loadMarked(),_=_mdParseAndSanitize(v)}catch{_=_mdToHtml(v)}const $=w!==y?`<div style="background:#fef3c7;color:#92400e;border-radius:8px;padding:8px 12px;margin-bottom:1rem;font-size:.85rem">
                       ${escapeHtml(t("policy_old_version_note",{version:w,current:y}))}</div>`:"";k.innerHTML=$+_,k.scrollTop=0}catch(h){k.innerHTML=`<p style="color:#dc2626">${escapeHtml(t("policy_load_failed"))}<br>
                 <small style="color:#94a3b8">${escapeHtml(h.message)}</small></p>`}}const b=p.querySelector("#pm-lang");b&&b.addEventListener("change",()=>{_policyLang=b.value,localStorage.setItem("fluxdrop_policy_lang",_policyLang),g(_policyLang)}),g(a)}let _policyHistoryCache=null;async function _fetchPolicyHistory(){if(_policyHistoryCache)return _policyHistoryCache;try{const e=await fetch(`${API_BASE_URL}/api/v1/policy/history`,{cache:"no-cache"});e.ok&&(_policyHistoryCache=await e.json())}catch{}return _policyHistoryCache||{}}function _mdToHtml(e){return e.replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/^### (.+)$/gm,'<h3 style="font-size:1rem;font-weight:700;color:#1e40af;margin:1.2em 0 .3em">$1</h3>').replace(/^## (.+)$/gm,'<h2 style="font-size:1.15rem;font-weight:700;color:#1e40af;margin:1.4em 0 .4em">$1</h2>').replace(/^# (.+)$/gm,'<h1 style="font-size:1.35rem;font-weight:800;color:#1e40af;margin:1.5em 0 .5em">$1</h1>').replace(/\*\*\*([\s\S]+?)\*\*\*/g,"<strong><em>$1</em></strong>").replace(/___([\s\S]+?)___/g,"<strong><em>$1</em></strong>").replace(/\*\*(.+?)\*\*/g,"<strong>$1</strong>").replace(/__(.+?)__/g,"<strong>$1</strong>").replace(/\*(.+?)\*/g,"<em>$1</em>").replace(/_(.+?)_/g,"<em>$1</em>").replace(/^[-*] (.+)$/gm,'<li style="margin-left:1.5em;margin-bottom:.3em;list-style-type:disc">$1</li>').replace(/^\d+\. (.+)$/gm,'<li style="margin-left:1.5em;margin-bottom:.3em;list-style-type:decimal">$1</li>').replace(/((?:<li[^>]*>.*?<\/li>\n?)+)/g,'<ul style="margin:.4em 0;padding-left:.5em">$1</ul>').replace(/\n{2,}/g,'</p><p style="margin:.6em 0">').replace(/\n/g,"<br>")}async function checkAndShowPolicies(e){let n;try{n=await apiCall("/api/v1/policy/status","GET",null,!0)}catch(c){if(c.message==="SESSION_EXPIRED")return;e();return}const o=[];if(n.token_valid===!1){authToken=null,currentUsername=null,localStorage.removeItem("fluxdrop_token"),localStorage.removeItem("fluxdrop_username"),renderApp("login"),showMessage(t("session_expired"),t("session_expired_msg"));return}if(n.needs_tos&&o.push({type:"tos",version:n.current_tos}),n.needs_pp&&o.push({type:"pp",version:n.current_pp}),o.length===0){e();return}document.getElementById("fd-boot-loading")?.remove();async function i(){if(o.length===0){e();return}const{type:c,version:s}=o.shift();await _showPolicyAgreementModal(c,s,i)}i()}async function _showPolicyAgreementModal(e,n,o,i={}){const c=_policyLabel(e),s=await _fetchVersions(),a=s.languages||{},l=s[e]||{},r=Object.keys(l).length?Object.keys(l):["eng"];let p=r.includes(_policyLang)?_policyLang:r[0];n||(n=l[p]||"");function f(){m.disabled=!1,m.style.opacity="1",m.style.cursor="pointer"}const d=document.createElement("div");d.setAttribute("role","dialog"),d.setAttribute("aria-modal","true"),d.setAttribute("aria-label",c),d.style.cssText=["position:fixed;top:0;left:0;width:100%;height:100%;z-index:10001","background:rgba(0,0,0,.65);display:flex;align-items:center;justify-content:center;padding:1rem","animation:fd-fade-in .18s ease"].join(";"),d.innerHTML=`
        <div class="fd-modal-panel-in" style="background:#fff;border-radius:1rem;width:100%;max-width:720px;
                    max-height:92vh;display:flex;flex-direction:column;overflow:hidden;
                    box-shadow:0 24px 48px rgba(0,0,0,.4)">
            <div style="padding:1.25rem 1.5rem;background:#eff6ff;border-bottom:1px solid #bfdbfe;
                        display:flex;justify-content:space-between;align-items:flex-start;flex-wrap:wrap;gap:.5rem">
                <div>
                    <h2 style="font-size:1.1rem;font-weight:700;color:#1e40af;margin:0 0 .25rem;display:flex;align-items:center;gap:.5rem">
                        ${t("policy_review_title_"+e)}
                        ${_langSelectorHtml(r,a,p,"pam-lang")}
                    </h2>
                    <p style="font-size:.85rem;color:#3730a3;margin:0">
                        ${t("policy_version_note",{version:n})}
                    </p>
                </div>
            </div>
            <div id="pam-body" class="fd-md-body" data-fd-notranslate style="padding:1.5rem;overflow-y:auto;flex:1;
                                      font-size:.92rem;line-height:1.7;color:#1e293b">
                <div id="pam-skeleton" style="padding:.5rem 0">
                    ${Array.from({length:18},(y,k)=>`<div style="height:13px;border-radius:4px;margin-bottom:10px;width:${[92,78,85,65,88,70,95,60,82,74,90,55,87,72,80,68,93,63][k]+"%"};background:linear-gradient(90deg,var(--fd-skel-base,#e2e8f0) 25%,var(--fd-skel-shine,#f1f5f9) 50%,var(--fd-skel-base,#e2e8f0) 75%);background-size:200% 100%;animation:fd-shimmer 1.4s infinite"></div>`).join("")}
                </div>
            </div>
            <div style="padding:1rem 1.5rem;border-top:1px solid #e2e8f0;
                        display:flex;align-items:center;justify-content:space-between;gap:1rem;background:#f8fafc">
                <span id="pam-scroll-hint" style="font-size:.82rem;color:#94a3b8">
                    ${t("policy_scroll_hint")}
                </span>
                <div style="display:flex;gap:8px">
                    <button id="pam-decline-btn" class="btn" style="background:#e2e8f0;color:#1e293b">
                        ${t("policy_decline_btn")}
                    </button>
                    <button id="pam-agree-btn" class="btn" disabled style="opacity:.45;cursor:not-allowed;white-space:nowrap">
                        ${t("policy_agree_btn_"+e)}
                    </button>
                </div>
            </div>
        </div>`,document.body.appendChild(d);const u=d.querySelector("#pam-body"),m=d.querySelector("#pam-agree-btn"),g=d.querySelector("#pam-scroll-hint");u.addEventListener("scroll",()=>{u.scrollHeight-u.scrollTop-u.clientHeight<40&&(f(),g.textContent=t("policy_scroll_done"))}),m.addEventListener("click",async()=>{if(i.preview){window.fdCloseOverlay(d),showToast("Preview: nothing saved");return}m.disabled=!0,m.textContent=t("policy_saving");const y=showSpinnerOverlay("Saving your agreement…",{minMs:1e3});try{await withMinDelay(apiCall("/api/v1/policy/accept","POST",{[e]:n}),1e3),y(),window.fdCloseOverlay(d),o()}catch(k){if(y(),k.message==="SESSION_EXPIRED"){window.fdCloseOverlay(d);return}m.disabled=!1,m.textContent=t("policy_agree_btn_"+e),showMessage(t("msg_error"),t("policy_save_failed")+": "+k.message)}}),d.querySelector("#pam-decline-btn").addEventListener("click",()=>{if(window.fdCloseOverlay(d),i.preview){showMessage(t("policy_not_accepted"),t("policy_logout_msg"));return}showMessage(t("policy_not_accepted"),t("policy_logout_msg")),handleLogout()});const x=d.querySelector("#pam-lang");x&&x.addEventListener("change",()=>{p=x.value,_policyLang=p,localStorage.setItem("fluxdrop_policy_lang",p),m.disabled=!0,m.style.opacity=".45",m.style.cursor="not-allowed",g.textContent=t("policy_scroll_hint"),w(p)});async function w(y){const k=l[y]||n;u.innerHTML=`<div id="pam-skeleton" style="padding:.5rem 0">
            ${Array.from({length:18},(h,v)=>`<div style="height:13px;border-radius:4px;margin-bottom:10px;width:${[92,78,85,65,88,70,95,60,82,74,90,55,87,72,80,68,93,63][v]+"%"};background:linear-gradient(90deg,var(--fd-skel-base,#e2e8f0) 25%,var(--fd-skel-shine,#f1f5f9) 50%,var(--fd-skel-base,#e2e8f0) 75%);background-size:200% 100%;animation:fd-shimmer 1.4s infinite"></div>`).join("")}
        </div>`,u.scrollTop=0;try{const h=await fetch(_policyUrl(e,y,k),{cache:"no-cache",signal:AbortSignal.timeout(15e3)});if(!h.ok)throw new Error(`HTTP ${h.status}`);const v=await h.text();try{await _loadMarked(),u.innerHTML=_mdParseAndSanitize(v)}catch{u.innerHTML=_mdToHtml(v)}u.scrollHeight<=u.clientHeight+40&&(f(),g.textContent="")}catch(h){const _=h.name==="TimeoutError"||h.name==="AbortError"?t("policy_load_slow"):`${t("policy_load_failed")} (${h.message})`;u.innerHTML=`
                <p style="color:#dc2626">${escapeHtml(_)}</p>
                <p>
                    <button id="pam-retry-btn" class="btn" style="background:#2563eb;margin-right:8px">${escapeHtml(t("retry_btn"))}</button>
                    ${escapeHtml(t("policy_load_retry_hint"))}
                </p>`;const $=u.querySelector("#pam-retry-btn");$&&$.addEventListener("click",()=>w(y)),f(),g.textContent=""}}w(p)}function renderLoginView(){appRoot.dataset.fdLanding||renderLandingView(),_showAuthModal("login")}function renderRegisterView(){appRoot.dataset.fdLanding||renderLandingView(),_showAuthModal("register")}function _showAuthModal(e){document.getElementById("fd-auth-modal")?.remove();const n=document.createElement("div");n.id="fd-auth-modal",n.style.cssText="position:fixed;inset:0;background:rgba(15,23,42,.48);display:flex;align-items:center;justify-content:center;z-index:9500;padding:1rem;backdrop-filter:blur(4px);animation:fd-fade-in .18s ease",n.innerHTML=`
        <div id="fd-auth-card"
             style="background:var(--fd-surface,#fff);border-radius:1.25rem;width:100%;
                    max-width:400px;box-shadow:0 24px 64px rgba(0,0,0,.3);overflow:hidden;
                    animation:fd-modal-in .22s cubic-bezier(.22,1,.36,1)">

            <!-- Tabs -->
            <div style="display:flex;border-bottom:2px solid var(--fd-border,#e2e8f0)">
                <button id="fd-tab-login" data-tab="login"
                    style="flex:1;padding:.85rem 1rem;background:none;border:none;
                           font-weight:700;font-size:.93rem;cursor:pointer;font-family:inherit;
                           color:#3b82f6;border-bottom:2px solid #3b82f6;margin-bottom:-2px;
                           transition:color .15s,border-color .15s">
                    ${t("login")}
                </button>
                <button id="fd-tab-register" data-tab="register"
                    style="flex:1;padding:.85rem 1rem;background:none;border:none;
                           font-weight:600;font-size:.93rem;cursor:pointer;font-family:inherit;
                           color:#94a3b8;border-bottom:2px solid transparent;margin-bottom:-2px;
                           transition:color .15s,border-color .15s">
                    ${t("register")}
                </button>
            </div>

            <div style="padding:1.5rem">
                <!-- Google OAuth (visual-only placeholder) -->
                <button id="fd-google-btn" disabled title="${t("google_coming_soon")}"
                    style="width:100%;display:flex;align-items:center;justify-content:center;
                           gap:.65rem;padding:.72rem 1rem;border:1.5px solid var(--fd-border,#e2e8f0);
                           border-radius:.75rem;background:var(--fd-surface,#fff);font-size:.9rem;
                           font-weight:600;color:var(--fd-text,#374151);cursor:not-allowed;
                           opacity:.6;margin-bottom:1rem;font-family:inherit">
                    <svg width="18" height="18" viewBox="0 0 18 18" style="flex-shrink:0" aria-hidden="true">
                        <path fill="#4285F4" d="M17.64 9.2c0-.637-.057-1.251-.164-1.84H9v3.481h4.844c-.209 1.125-.843 2.078-1.796 2.716v2.259h2.908C16.658 14.016 17.64 11.707 17.64 9.2z"/>
                        <path fill="#34A853" d="M9 18c2.43 0 4.467-.806 5.956-2.184l-2.908-2.259c-.806.54-1.837.86-3.048.86-2.344 0-4.328-1.584-5.036-3.711H.957v2.332A8.997 8.997 0 0 0 9 18z"/>
                        <path fill="#FBBC05" d="M3.964 10.706A5.41 5.41 0 0 1 3.682 9c0-.593.102-1.17.282-1.706V4.962H.957A8.996 8.996 0 0 0 0 9c0 1.452.348 2.827.957 4.038l3.007-2.332z"/>
                        <path fill="#EA4335" d="M9 3.58c1.321 0 2.508.454 3.44 1.345l2.582-2.58C13.463.891 11.426 0 9 0A8.997 8.997 0 0 0 .957 4.962L3.964 6.294C4.672 4.167 6.656 3.58 9 3.58z"/>
                    </svg>
                    ${t("continue_with_google")}
                    <span style="font-size:.75rem;color:#94a3b8;font-weight:400">(${t("google_coming_soon")})</span>
                </button>

                <!-- Divider -->
                <div style="display:flex;align-items:center;gap:.6rem;margin-bottom:1rem">
                    <div style="flex:1;height:1px;background:var(--fd-border,#e2e8f0)"></div>
                    <span style="font-size:.8rem;color:#94a3b8">${t("auth_or")}</span>
                    <div style="flex:1;height:1px;background:var(--fd-border,#e2e8f0)"></div>
                </div>

                <!-- Login form -->
                <form id="fd-login-form"
                      style="display:${e==="login"?"flex":"none"};flex-direction:column;gap:.75rem">
                    <input type="text" id="username" class="w-full p-3 border rounded-lg"
                           placeholder="${t("username")}" required autocomplete="username">
                    <input type="password" id="password" class="w-full p-3 border rounded-lg"
                           placeholder="${t("password")}" required autocomplete="current-password">
                    <button type="submit" class="btn w-full">${t("login")}</button>
                </form>

                <!-- Register form -->
                <form id="fd-register-form"
                      style="display:${e==="register"?"flex":"none"};flex-direction:column;gap:.75rem">
                    <input type="text" id="reg-username" class="w-full p-3 border rounded-lg"
                           placeholder="${t("placeholder_username")}" required autocomplete="username">
                    <input type="text" id="reg-nickname" class="w-full p-3 border rounded-lg"
                           placeholder="${t("placeholder_nickname")}" required autocomplete="nickname">
                    <input type="email" id="reg-email" class="w-full p-3 border rounded-lg"
                           placeholder="${t("placeholder_email")}" required autocomplete="email">
                    <input type="password" id="reg-password" class="w-full p-3 border rounded-lg"
                           placeholder="${t("password")}" required autocomplete="new-password">
                    <button type="submit" class="btn w-full">${t("register")}</button>
                </form>
            </div>
        </div>`,document.body.appendChild(n),n.querySelectorAll("#fd-tab-login, #fd-tab-register").forEach(o=>{o.addEventListener("click",()=>{const i=o.id==="fd-tab-login"?"login":"register";["login","register"].forEach(c=>{const s=n.querySelector("#fd-tab-"+c),a=n.querySelector("#fd-"+c+"-form"),l=c===i;s.style.color=l?"#3b82f6":"#94a3b8",s.style.fontWeight=l?"700":"600",s.style.borderBottomColor=l?"#3b82f6":"transparent",a.style.display=l?"flex":"none"})})}),n.addEventListener("click",o=>{o.target===n&&window.fdCloseOverlay(n)}),n.querySelector("#fd-login-form").addEventListener("submit",handleLogin),n.querySelector("#fd-register-form").addEventListener("submit",handleRegister)}function renderFileBrowserView(){appRoot.innerHTML=`
        <div class="card" style="min-height:520px">
            <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:8px;margin-bottom:1rem;flex-wrap:wrap">
                <h2 class="text-2xl font-semibold text-blue-800" style="flex-shrink:0">${t("file_browser_title")}</h2>
                <div style="display:flex;gap:6px;align-items:center;min-width:0;flex-wrap:wrap;justify-content:flex-end">
                    <!-- Mobile-only collapse toggle -->
                    <button id="btn-toolbar-toggle" class="fd-toolbar-toggle btn text-sm"
                        style="display:none;padding:.4rem .6rem;font-size:15px" title="Toolbar">⋯</button>
                    <!-- Toolbar buttons — collapsible on mobile -->
                    <div id="fd-toolbar-btns" style="display:flex;gap:6px;flex-wrap:wrap;justify-content:flex-end">
                        <button id="btn-up" class="btn bg-gray-300 text-black text-sm" style="padding:.45rem .9rem">${t("up")}</button>
                        <button id="btn-refresh" class="btn text-sm" style="padding:.45rem .9rem">${t("refresh")}</button>
                        <button id="btn-create-folder" class="btn bg-gray-200 text-black text-sm" style="padding:.45rem .9rem">${t("create_a_folder")}</button>
                        <button id="btn-browse-cdn" class="btn bg-yellow-300 text-black text-sm" style="padding:.45rem .9rem;${isAdmin?"":"display:none"}">${t("browse_cdn")}</button>
                        <button id="btn-trash" class="btn text-sm" style="background:#dc2626;color:#fff;padding:.45rem .9rem" title="${t("trash_title")}">${t("trash_bin_button")}</button>
                        <button id="btn-folders-mixed" class="btn text-sm" style="padding:.45rem .9rem" title="${t("folder_sort_first")}"></button>
                    </div>
                </div>
            </div>

            <div id="path-breadcrumb" class="text-sm text-gray-600 mb-4"></div>

            <!-- Selection action bar — always in the DOM so activating it never
                 shifts the file list.  Invisible when nothing is selected.
                 Ghost content (opacity:0 buttons) is injected by _updateSelBar()
                 immediately after this template is set as innerHTML. -->
            <div id="fd-sel-bar"
                 style="border-radius:8px;padding:7px 12px;margin-bottom:8px;
                        display:flex;align-items:center;gap:8px;flex-wrap:wrap;font-size:13px;
                        background:var(--fd-accent-bg,#eff6ff);border:1px solid var(--fd-accent-border,#bfdbfe)">
            </div>

            <!-- Outer drag-and-drop zone — covers both the upload toolbar and the
                 file list so the entire content area accepts drops.
                 fd-upload-wrap defaults to hidden; JS reveals it when a fine pointer
                 (mouse/trackpad) is detected, so the form is never shown on touch-only
                 devices even if the CSS is cached or overridden. -->
            <div id="fd-drop-zone"
                 style="border:2px dashed transparent;border-radius:10px;
                        transition:border-color .15s,background .15s">

                <div class="mb-4 fd-upload-wrap" id="fd-upload-wrap" style="display:none">
                    <!-- Hidden real file input — triggered programmatically -->
                    <input type="file" id="upload-file" multiple style="display:none" />
                    <form id="upload-form" style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;row-gap:6px">
                        <button type="button" id="btn-file-choose" class="btn text-sm"
                            style="background:#e2e8f0;color:#374151;font-weight:500;flex-shrink:0">
                            📎 <span id="upload-file-label">${t("no_file_selected")!=="no_file_selected"?t("no_file_selected"):"Choose files…"}</span>
                        </button>
                        <button type="button" id="btn-folder-toggle" class="btn text-sm"
                            style="background:#0369a1;flex-shrink:0;padding:.45rem .75rem" title="${t("folder_mode")}">${t("folder_button")}</button>
                        <label class="text-sm" style="flex-shrink:0;white-space:nowrap"><input type="checkbox" id="upload-protected" /> ${t("protected")}</label>
                        <button class="btn" id="btn-upload-submit" type="submit" style="flex-shrink:0;padding:.45rem .9rem">${t("upload")}</button>
                        <span id="upload-spinner" style="display:none;font-size:18px;animation:spin 0.8s linear infinite">⏳</span>
                        <button type="button" id="btn-show-queue"
                            class="btn text-sm hidden"
                            style="background:#4f46e5;flex-shrink:0"
                            title="${t("upload_queue")}">
                            📋 ${t("upload_queue")} (<span id="queue-count">0</span>)
                        </button>
                        <button type="button" id="btn-resume-interrupted"
                            class="btn text-sm hidden"
                            style="background:#f59e0b;flex-shrink:0"
                            title="${t("interrupted")}">
                            ⟳ ${t("interrupted")} (<span id="interrupted-count">0</span>)
                        </button>
                    </form>
                </div>

                <!-- Drop hint — appears in the file-list gap while dragging over -->
                <div id="fd-drop-hint"
                     style="display:none;padding:14px 0 8px;text-align:center;
                            color:var(--fd-accent,#3b82f6);font-size:13px;
                            font-weight:500;pointer-events:none">
                    ⬆ ${escapeHtml(t("drop_hint"))}
                </div>

                <div id="file-list" class="mt-4" style="min-height:320px;user-select:none"></div>

            </div>

            <!-- Mobile-only floating upload button. Hidden by default;
                 _initMobileUploadFab() reveals it on touch-only devices —
                 the exact inverse of fd-upload-wrap's own visibility check,
                 since that toolbar hides itself there and nothing replaced it.
                 Bottom-LEFT to match #ul-tray's side (renderUploadTray, same
                 corner makes sense for an upload trigger) and to avoid sitting
                 under #dl-tray on the right; z-index above both trays (900)
                 so it stays reachable even while a transfer is in progress,
                 but below dialogs (1000+), which cover and dim all three. -->
            <button id="fd-mobile-upload-fab" type="button" title="${t("upload")}"
                style="display:none;position:fixed;left:18px;bottom:22px;width:52px;height:52px;
                       border-radius:50%;background:#2563eb;color:#fff;border:none;
                       align-items:center;justify-content:center;font-size:22px;
                       box-shadow:0 6px 16px rgba(0,0,0,.3);z-index:950;cursor:pointer">⬆</button>
        </div>
    `,document.getElementById("btn-refresh").addEventListener("click",()=>loadDirectory(currentPath)),document.getElementById("btn-up").addEventListener("click",()=>{if(currentPath==="/"||currentPath==="/cdn")return;let l=currentPath.replace(/\/+$/,""),r=l.lastIndexOf("/");r<=0?l="/":l=l.slice(0,r),navigateTo(l)}),document.getElementById("btn-create-folder").addEventListener("click",promptCreateFolder),document.getElementById("btn-browse-cdn").addEventListener("click",()=>navigateTo("/cdn")),document.getElementById("btn-trash").addEventListener("click",openTrashView),document.getElementById("btn-toolbar-toggle").addEventListener("click",()=>{document.getElementById("fd-toolbar-btns").classList.toggle("fd-toolbar-open")}),document.getElementById("btn-file-choose").addEventListener("click",()=>{document.getElementById("upload-file").click()}),document.getElementById("upload-file").addEventListener("change",function(){const l=this.files?this.files.length:0,r=document.getElementById("upload-file-label");r&&(r.textContent=l===0?t("no_file_selected")!=="no_file_selected"?t("no_file_selected"):"Choose files…":l===1?this.files[0].name:`${l} files selected`),_mobileUploadPending&&(_mobileUploadPending=!1,l>0&&handleUploadForm({preventDefault(){}}))});function e(){const l=document.getElementById("btn-folders-mixed");l&&(l.textContent=sortFoldersMixed?t("folder_sort_mix"):t("folder_sort_first"),l.style.background=sortFoldersMixed?"#6b7280":"#0369a1")}e(),document.getElementById("btn-folders-mixed").addEventListener("click",()=>{sortFoldersMixed=!sortFoldersMixed,localStorage.setItem("fluxdrop_sort_mixed",JSON.stringify(sortFoldersMixed)),e(),loadDirectory(currentPath)}),document.getElementById("upload-form").addEventListener("submit",handleUploadForm);let n=!1;const o=document.getElementById("btn-folder-toggle"),i=document.getElementById("upload-file");o.addEventListener("click",()=>{n=!n,n?(i.setAttribute("webkitdirectory",""),i.setAttribute("mozdirectory",""),i.removeAttribute("multiple"),o.textContent=t("file_button"),o.style.background="#6366f1",o.title=t("files_mode")):(i.removeAttribute("webkitdirectory"),i.removeAttribute("mozdirectory"),i.setAttribute("multiple",""),o.textContent=t("folder_button"),o.style.background="#0369a1",o.title=t("folder_mode")),i.value=""}),(function(){const r=document.getElementById("fd-upload-wrap");if(!r)return;const p=window.matchMedia("(pointer: fine)"),f=window.matchMedia("(hover: hover)");function d(){p.matches||f.matches?r.style.removeProperty("display"):r.style.display="none"}d(),p.addEventListener("change",d),f.addEventListener("change",d)})(),(function(){const r=document.getElementById("fd-mobile-upload-fab");if(!r)return;const p=window.matchMedia("(pointer: fine)"),f=window.matchMedia("(hover: hover)"),d=window.matchMedia("(max-width: 820px)");function u(){const m=!(p.matches||f.matches)||d.matches;r.style.display=m?"flex":"none"}u(),p.addEventListener("change",u),f.addEventListener("change",u),d.addEventListener("change",u),r.addEventListener("click",()=>{_mobileUploadPending=!0,document.getElementById("upload-file").click()})})(),(function(){const r=document.getElementById("fd-drop-zone"),p=document.getElementById("fd-drop-hint");if(!r||!window.matchMedia("(pointer: fine)").matches)return;let f=0;function d(m){f=m?Math.max(f,1):0,r.style.borderColor=m?"var(--fd-accent,#3b82f6)":"transparent",r.style.background=m?"var(--fd-accent-bg,#eff6ff)":"",p&&(p.style.display=m?"block":"none")}r.addEventListener("dragenter",m=>{m.preventDefault(),f++,d(!0)}),r.addEventListener("dragleave",()=>{--f<=0&&d(!1)}),r.addEventListener("dragover",m=>m.preventDefault());async function u(m){const g=[];let b=!1;async function x(y,k){if(y.isFile){const h=await new Promise((v,_)=>y.file(v,_));try{Object.defineProperty(h,"webkitRelativePath",{value:k+y.name,configurable:!0,writable:!1})}catch{}g.push({file:h,rel:k+y.name})}else if(y.isDirectory){b=!0;const h=y.createReader();let v;do{v=await new Promise((_,$)=>h.readEntries(_,$));for(const _ of v)await x(_,k+y.name+"/")}while(v.length>0)}}const w=[];for(let y=0;y<m.length;y++){const k=m[y];if(k.kind!=="file")continue;const h=k.webkitGetAsEntry?.();if(h)w.push(h);else{const v=k.getAsFile();v&&g.push({file:v,rel:v.name})}}return await Promise.all(w.map(y=>x(y,""))),{results:g,hasDir:b}}r.addEventListener("drop",async m=>{m.preventDefault(),d(!1);const{results:g,hasDir:b}=await u(m.dataTransfer.items);if(!g.length)return;b&&!n?(n=!0,o&&(o.textContent=t("file_button")||"📄 Files",o.style.background="#6366f1",o.title=t("files_mode")||"Switch to file mode")):!b&&n&&(n=!1,o&&(o.textContent=t("folder_button")||"📁 Folder",o.style.background="#0369a1",o.title=t("folder_mode")||"Switch to folder mode"));const x=document.getElementById("upload-file-label");x&&(x.textContent=g.length===1?g[0].file.name:`${g.length} items dropped`);const w=document.getElementById("upload-protected")?.checked||!1;if(currentPath.startsWith("/cdn")){showMessage(t("upload_title"),t("cdn_upload_unavailable"));return}const y="user",k=currentPath.endsWith("/")?currentPath:currentPath+"/",h=g.map(({file:v,rel:_})=>({file:v,destRel:k+_,ownerType:y,isProtected:w}));if(h.length===1){_uploadRunStart();let v=0,_=0;try{await uploadChunked(h[0].file,h[0].destRel,{ownerType:y}),v=1,showMessage(t("upload_successful"),t("upload_success_msg",{name:h[0].file.name})),loadDirectory(currentPath,{quiet:!0})}catch($){$.name!=="PauseSignal"&&$.message!=="Upload cancelled"&&(_=1,showMessage(t("upload_failed"),$.message||String($)))}finally{_uploadRunEnd(v,_)}}else{const[v,..._]=h;window._uploadQueue=[...window._uploadQueue||[],..._];const $=()=>{const S=document.getElementById("btn-show-queue"),T=document.getElementById("queue-count");if(S&&T){const M=window._uploadQueue;M.length>0?(S.classList.remove("hidden"),T.textContent=M.length):S.classList.add("hidden")}};$(),_lastUploadBatchCount+=h.length,_runUploadBatch(v,$,()=>{})}})})(),window._uploadQueue=window._uploadQueue||[];function c(){const l=document.getElementById("btn-show-queue"),r=document.getElementById("queue-count");if(!l||!r)return;const p=window._uploadQueue;p.length>0?(l.classList.remove("hidden"),r.textContent=p.length):l.classList.add("hidden")}function s(){const l=document.getElementById("btn-resume-interrupted"),r=document.getElementById("interrupted-count");if(!l||!r)return;const p=getAllInterruptedUploads();p.length>0?(l.classList.remove("hidden"),r.textContent=p.length):l.classList.add("hidden")}c(),s(),document.getElementById("btn-show-queue").addEventListener("click",()=>{openUploadQueuePanel(c)});function a(){s()}document.getElementById("btn-resume-interrupted").addEventListener("click",()=>{openInterruptedManager(s)}),(function(){const r=_APP_BASE.replace(/[.*+?^${}()|[\]\\]/g,"\\$&"),p=window.location.pathname.match(new RegExp("^"+r+"/files(/.*)?$"));if(p)try{currentPath=decodeURIComponent(p[1]||"/")}catch{currentPath=p[1]||"/"}_syncUrlToPath(currentPath)})(),loadDirectory(currentPath)}function apiPathFor(e){return e||(e="/"),e.startsWith("/")||(e="/"+e),`/api/v1/list${encodePath(e)}`}function skeletonRows(e=6){const n=["background:linear-gradient(90deg,var(--fd-skel-base,#e2e8f0) 25%,var(--fd-skel-shine,#f1f5f9) 50%,var(--fd-skel-base,#e2e8f0) 75%)","background-size:200% 100%","animation:fd-shimmer 1.4s infinite","border-radius:4px","display:inline-block"].join(";");if(!document.getElementById("fd-shimmer-style")){const c=document.createElement("style");c.id="fd-shimmer-style",c.textContent="@keyframes fd-shimmer{0%{background-position:200% 0}100%{background-position:-200% 0}}",document.head.appendChild(c)}const o=[["55%","8%","14%"],["40%","10%","14%"],["62%","7%","14%"],["48%","9%","14%"],["35%","11%","14%"],["58%","8%","14%"]],i=["55%","40%","65%","48%","35%","60%"];return Array.from({length:e},(c,s)=>{const a=i[s%i.length];return`<tr class="border-t">
            <td style="padding:9px 8px;vertical-align:middle">
                <span style="${n};width:${a};height:14px"></span>
            </td>
            <td style="padding:9px 8px;vertical-align:middle">
                <span style="${n};width:70%;height:13px"></span>
            </td>
            <td style="padding:9px 8px;vertical-align:middle" class="fd-col-mtime">
                <span style="${n};width:80%;height:13px"></span>
            </td>
            <td style="padding:9px 8px;vertical-align:middle;text-align:right">
                <span style="${n};width:64px;height:24px;border-radius:6px;margin-left:4px"></span>
                <span style="${n};width:52px;height:24px;border-radius:6px;margin-left:4px"></span>
                <span style="${n};width:48px;height:24px;border-radius:6px;margin-left:4px"></span>
            </td>
        </tr>`}).join("")}let _dirLoadGen=0,_dirRenderedPath=null;async function loadDirectory(e,{quiet:n=!1}={}){const o=document.getElementById("file-list"),i=document.getElementById("path-breadcrumb");e||(e="/"),e.startsWith("/")||(e="/"+e),currentPath=e,(function(p){const f=p.replace(/\/+$/,"").split("/").filter((m,g)=>g===0?!0:!!m);let d="",u="";f.forEach((m,g)=>{if(g===0)u="/",d+=`<button onclick="navigateTo('/')" style="background:none;border:none;color:#3b82f6;cursor:pointer;font-weight:600;padding:0 2px">${t("fluxdrop_file_manager_path_root")}</button>`;else{u=u.endsWith("/")?u+m:u+"/"+m;const b=u;d+=' <span style="color:#94a3b8">/</span> ',g===f.length-1?d+=`<span style="color:#1e293b;font-weight:600" data-fd-notranslate>${escapeHtml(m)}</span>`:d+=`<button onclick="navigateTo('${escapeHtmlAttr(b)}')" style="background:none;border:none;color:#3b82f6;cursor:pointer;padding:0 2px" data-fd-notranslate>${escapeHtml(m)}</button>`}}),i.innerHTML=d})(e);function c(){const r=[{key:"name",label:"Name",align:"left"},{key:"size",label:"Size",align:"left"},{key:"mtime",label:"Modified",align:"left",cls:"fd-col-mtime"}],p=(u,m)=>`padding:8px;font-size:12px;font-weight:600;color:#64748b;text-align:${u};user-select:none;white-space:nowrap;`,f="background:none;border:none;cursor:pointer;font-size:12px;font-weight:700;color:#64748b;padding:0;display:inline-flex;align-items:center;gap:3px;";return`<thead><tr style="border-bottom:2px solid #e2e8f0">
            ${r.map(u=>{const m=currentSort.key===u.key?currentSort.dir==="asc"?" ▲":" ▼":" ⇅",g=currentSort.key===u.key?"color:#2563eb;":"",b=u.cls?` class="${u.cls}"`:"";return`<th style="${p(u.align)}"${b}>
                <button onclick="window._sortBy('${u.key}')"
                    style="${f}${g}">${u.label}<span style="font-size:10px" aria-hidden="true">${m}</span></button>
            </th>`}).join("")}
            <th style="padding:4px 2px;font-size:14px;font-weight:400;color:#94a3b8;text-align:right;width:1px;white-space:nowrap">⋮</th>
        </tr></thead>`}const s=`<table style="width:100%;table-layout:fixed;border-collapse:collapse">
        <colgroup>
            <col style="width:auto">
            <col style="width:8%">
            <col class="fd-col-mtime" style="width:17%">
            <col style="width:72px">
        </colgroup>`,a=++_dirLoadGen;n&&_dirRenderedPath===e||(_dirRenderedPath=null,o.innerHTML=s+c()+`<tbody>${skeletonRows(7)}</tbody></table>`);try{const r=e==="/"?"/api/v1/list/":`/api/v1/list${encodePath(e)}`,p=await apiCall(r,"GET",null,!0);if(a!==_dirLoadGen)return;_dirRenderedPath=e;const f=p.entries||[];if(f.length===0){o.innerHTML=`<p class="text-sm text-gray-600" style="padding:1rem">${t("empty_folder")}</p>`,_updateSelBar();return}const u=sortEntries(f).map(m=>renderEntryRow(m)).join("");o.innerHTML=s+c()+`<tbody>${u}</tbody></table>`,attachRowListeners(),_applySelectionVisuals(),_updateSelBar()}catch(r){if(r.message==="SESSION_EXPIRED"||a!==_dirLoadGen)return;_dirRenderedPath=null;const p=r.code==="cdn_admin_only"?t("cdn_admin_only"):r.message;o.innerHTML=`<p class="text-sm text-red-600" style="padding:1rem">${escapeHtml(t("load_dir_failed",{msg:p}))}</p>`,_updateSelBar()}}let _dirRefreshTimer=null,_dirRefreshFirst=0;function _refreshDirSoon(){const e=Date.now();_dirRefreshTimer||(_dirRefreshFirst=e),clearTimeout(_dirRefreshTimer);const n=Math.max(0,Math.min(500,_dirRefreshFirst+2e3-e));_dirRefreshTimer=setTimeout(()=>{_dirRefreshTimer=null,loadDirectory(currentPath,{quiet:!0})},n)}function sortEntries(e){const{key:n,dir:o}=currentSort,i=o==="asc"?1:-1;function c(s,a){if(!sortFoldersMixed&&s.is_dir!==a.is_dir)return s.is_dir?-1:1;let l,r;return n==="size"?(l=s.is_dir?-1:s.size||0,r=a.is_dir?-1:a.size||0,i*(l-r)):n==="mtime"?(l=s.mtime||"",r=a.mtime||"",i*l.localeCompare(r)):i*(s.name||"").localeCompare(a.name||"",void 0,{sensitivity:"base"})}return e.slice().sort(c)}window._sortBy=function(e){currentSort.key===e?currentSort.dir=currentSort.dir==="asc"?"desc":"asc":currentSort={key:e,dir:"asc"},localStorage.setItem("fluxdrop_sort",JSON.stringify(currentSort)),loadDirectory(currentPath)};function _ab(e,n,o,i){const c=Object.entries(i).map(([s,a])=>`data-${s}="${a}"`).join(" ");return`<button class="${n}"
        style="background:${o};color:white;border:none;border-radius:6px;
               padding:3px 8px;font-size:11px;font-weight:600;cursor:pointer;
               white-space:nowrap;line-height:1.6"
        ${c}>${e}</button>`}function renderEntryRow(e){const n=escapeHtml(e.name),o=e.path,i=escapeHtmlAttr(o),c=e.is_dir&&e.size!=null,s=c&&e.file_count!=null?` title="${e.file_count} file${e.file_count!==1?"s":""}"`:"",a=e.is_dir?`<span class="folder-size-cell" data-path="${i}" ${c?'data-warm="1"':""}${s}
               style="color:#94a3b8">${c?formatBytes(e.size):"…"}</span>`:formatBytes(e.size),l='style="padding:9px 8px;vertical-align:middle;overflow:hidden;max-width:0"',r=e.is_dir?`<button class="open-btn fd-entry-name" data-path="${i}"
               style="background:none;border:none;cursor:pointer;font-weight:600;
                      color:var(--fd-accent,#2563eb);font-size:14px;text-align:left;padding:0;
                      white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:100%;display:block"
               data-fd-notranslate title="${i}">📁 ${n}</button>`:`<button class="preview-btn fd-entry-name" data-path="${i}"
               style="background:none;border:none;cursor:pointer;font-weight:500;
                      color:var(--fd-text,#1e293b);font-size:14px;text-align:left;padding:0;
                      white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:100%;display:block"
               data-fd-notranslate title="${i}">📄 ${n}</button>`,p=e.uploader?`<div style="font-size:11px;color:#94a3b8;margin-top:2px">by ${escapeHtml(e.uploader)}</div>`:"",f=`<button class="fd-more-btn" data-path="${i}" data-is-dir="${e.is_dir?"1":"0"}"
        style="background:none;border:1px solid var(--fd-border,#e2e8f0);border-radius:5px;
               padding:2px 7px;cursor:pointer;font-size:16px;line-height:1.3;
               color:var(--fd-muted,#64748b);vertical-align:middle;flex-shrink:0"
        title="Actions">⋮</button>`,d='style="padding:9px 8px;vertical-align:middle;white-space:nowrap"';return`<tr class="border-t fd-file-row"
                data-path="${i}"
                data-is-dir="${e.is_dir?"1":"0"}"
                data-name="${escapeHtmlAttr(e.name)}"
                data-size="${e.size||0}"
                data-mtime="${escapeHtmlAttr(e.mtime||"")}"
                data-uploader="${escapeHtmlAttr(e.uploader||"")}"
                style="transition:background 0.12s;user-select:none">
        <td ${l}>
            <div style="display:flex;align-items:center;gap:5px;overflow:hidden">
                <span class="fd-sel-dot" style="display:none;width:14px;height:14px;flex-shrink:0;
                    border:2px solid var(--fd-accent,#3b82f6);border-radius:3px;align-items:center;
                    justify-content:center;font-size:9px;background:transparent"></span>
                <div style="min-width:0;flex:1;overflow:hidden">${r}${p}</div>
            </div>
        </td>
        <td ${d} class="text-sm text-gray-500">${a}</td>
        <td ${d} class="text-sm text-gray-500 fd-col-mtime"
            style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap"
            title="${escapeHtmlAttr(e.mtime||"")}">${formatMtime(e.mtime)}</td>
        <td style="padding:4px 2px;vertical-align:middle;text-align:right;width:1px;white-space:nowrap">${f}</td>
    </tr>`}window.enterDir=function(e){navigateTo(e)};function formatBytes(e){function n(o){return o>=100?Math.round(o).toString():o>=10?o.toFixed(1):o.toFixed(2)}return e<1024?e+" B":e<1048576?n(e/1024)+" kB":e<1073741824?n(e/1048576)+" MB":n(e/1073741824)+" GB"}function formatMtime(e){if(!e)return"—";const n=new Date(e);if(isNaN(n.getTime()))return e;const o=n.toLocaleTimeString([],{hour:"2-digit",minute:"2-digit"}),i=new Date,c=(a,l)=>a.getFullYear()===l.getFullYear()&&a.getMonth()===l.getMonth()&&a.getDate()===l.getDate();if(c(n,i))return t("fmt_today_at",{time:o});const s=new Date(i);return s.setDate(i.getDate()-1),c(n,s)?t("fmt_yesterday_at",{time:o}):n.toLocaleDateString([],{day:"numeric",month:"short",year:"numeric"})+" "+t("fmt_at_time",{time:o})}let _streamSaverLoaded=!1;function _loadStreamSaver(){return _streamSaverLoaded?Promise.resolve():new Promise((e,n)=>{const o=document.createElement("script");o.src=_APP_BASE+"/assets/streamsaver/StreamSaver.js",o.onload=()=>{_streamSaverLoaded=!0,typeof streamSaver<"u"&&(streamSaver.mitm=window.location.origin+_APP_BASE+"/assets/streamsaver/mitm.html"),e()},o.onerror=()=>n(new Error("StreamSaver unavailable")),document.head.appendChild(o)})}const _CAN_PICK=typeof window.showSaveFilePicker=="function";window.downloadFile=async function(e,n={}){if(activeDownloads.has(e)){renderDownloadTray();return}const o=n.filename||e.split("/").pop()||"download";let i=null,c;if(typeof window.showSaveFilePicker=="function"){const r=o.split(".").pop()||"",p=_mimeForExt(r);try{i=await window.showSaveFilePicker({suggestedName:o,types:p?[{description:"File",accept:{[p]:["."+r]}}]:void 0}),c="picker"}catch(f){if(f.name==="AbortError")return;logging_warn("showSaveFilePicker failed, falling to native:",f)}}c||(c="native");let s,a;if(n.directUrl)s=n.directUrl,a=n.totalSize||null;else try{const r=await mintDownloadToken(e),p=e.split("/").map(encodeURIComponent).join("/");s=`${API_BASE_URL}/api/v1/download${p}?dl_token=${encodeURIComponent(r.download_token)}`,a=r.total_size||null}catch(r){showMessage(t("download_failed"),r.message);return}if(c==="native"){const r={filename:o,totalSize:a,bytesReceived:0,status:"downloading",speed:null,eta:null,error:null,_writer:null,_abort:new AbortController,_resumeFrom:0,_chunks:[],_mode:"native",_dlUrl:s,_path:e,_fileHandle:null};activeDownloads.set(e,r),renderDownloadTray();const p=document.createElement("a");p.href=s,p.download=o,document.body.appendChild(p),p.click(),document.body.removeChild(p),r.status="done";const f=getTrayDismissDelay();setTimeout(()=>{activeDownloads.delete(e),renderDownloadTray()},Math.max(f,4e3)),renderDownloadTray();return}if(c==="blob"&&a&&a>512*1024*1024&&!confirm(`⚠ Your browser doesn't support streaming downloads to disk.

Downloading ${formatBytes(a)} will be buffered entirely in RAM before saving, which may freeze or crash the tab.

Use Chrome or Edge for large files. Continue anyway?`))return;const l={filename:o,totalSize:a,bytesReceived:0,status:"downloading",speed:null,eta:null,error:null,_writer:null,_abort:new AbortController,_resumeFrom:0,_chunks:[],_mode:c,_dlUrl:s,_path:e,_fileHandle:i};activeDownloads.set(e,l),renderDownloadTray(),await _runDownload(e,l)};async function _runDownload(e,n){if(!n._writer&&n._mode!=="blob")try{if(n._mode==="picker"){const s=n.filename.split(".").pop()||"",a=_mimeForExt(s);if(n._resumeFrom>0)if(n._fileHandle)n._writer=await n._fileHandle.createWritable({keepExistingData:!0}),await n._writer.seek(n._resumeFrom);else{n._resumeFrom=0,n.bytesReceived=0;const r=await window.showSaveFilePicker({suggestedName:n.filename,types:a?[{description:"File",accept:{[a]:["."+s]}}]:void 0});n._fileHandle=r,n._writer=await n._fileHandle.createWritable({keepExistingData:!1})}else{if(!n._fileHandle){const r=await window.showSaveFilePicker({suggestedName:n.filename,types:a?[{description:"File",accept:{[a]:["."+s]}}]:void 0});n._fileHandle=r}n._writer=await n._fileHandle.createWritable({keepExistingData:!1})}}else{const s=streamSaver.createWriteStream(n.filename,{size:n.totalSize||void 0});n._writer=s.getWriter()}}catch(s){if(s.name==="AbortError"){activeDownloads.delete(e),renderDownloadTray();return}n._mode="blob",n._writer=null,logging_warn("showSaveFilePicker/StreamSaver failed, falling back to blob:",s)}n.status="downloading",n._abort=new AbortController,renderDownloadTray();const o={...n._authHeader||{}};authToken&&!o.Authorization&&(o.Authorization=`Bearer ${authToken}`),n._resumeFrom>0&&(o.Range=`bytes=${n._resumeFrom}-`);const i=3,c=2e3;try{let s;for(let d=0;;d++)try{s=await fetchWithFallback(n._dlUrl,{headers:o,signal:n._abort.signal});break}catch(u){if(u.name==="AbortError"||d>=i)throw u;const m=c*Math.pow(2,d);n.status="downloading",n._retrying=!0;for(let g=Math.round(m/1e3);g>0;g--)n.error=`Network error — retrying in ${g}s (${d+1}/${i})`,renderDownloadTray(),await new Promise((b,x)=>{const w=setTimeout(b,1e3);n._abort.signal.addEventListener("abort",()=>{clearTimeout(w),x(new DOMException("Aborted","AbortError"))},{once:!0})});n._retrying=!1,n.error=null,renderDownloadTray()}if(!s.ok&&s.status!==206)throw new Error(`Server returned HTTP ${s.status}`);const a=s.headers.get("Content-Range");if(a){const d=a.match(/bytes \d+-\d+\/(\d+)/);d&&(n.totalSize=parseInt(d[1]))}else if(!n.totalSize){const d=s.headers.get("Content-Length");d&&(n.totalSize=parseInt(d))}renderDownloadTray();const l=s.body.getReader();let r=n.bytesReceived,p=Date.now();try{for(;;){const{done:d,value:u}=await l.read();if(d)break;n._mode==="blob"?n._chunks.push(u):await n._writer.write(u),n.bytesReceived+=u.byteLength,n._resumeFrom+=u.byteLength;const m=Date.now(),g=(m-p)/1e3;g>=.4&&(n.speed=(n.bytesReceived-r)/g,n.eta=n.speed>0&&n.totalSize?(n.totalSize-n.bytesReceived)/n.speed:null,r=n.bytesReceived,p=m),renderDownloadTray()}}catch(d){if(d.name!=="AbortError"&&(d.message?.includes("channel")||d.message?.includes("port1")||d.message?.includes("port2"))){if(n._writer){try{n._writer.abort?.()}catch{}n._writer=null}try{l.cancel("channel closed")}catch{}n._abort.abort(),n.status="cancelled",n._resumeFrom=0,n.bytesReceived=0,n.error="Browser dropped the download. Click Resume to start over.",renderDownloadTray();return}throw d}if(n._mode==="blob"){const d=new Blob(n._chunks);n._chunks=[];const u=document.createElement("a");u.href=URL.createObjectURL(d),u.download=n.filename,u.click(),setTimeout(()=>URL.revokeObjectURL(u.href),6e4)}else await n._writer.close(),n._writer=null;n.status="done",n.speed=null,n.eta=null;const f=getTrayDismissDelay();f>0&&!n._dismissScheduled&&(n._dismissScheduled=!0,setTimeout(()=>{activeDownloads.delete(e),renderDownloadTray()},f)),renderDownloadTray()}catch(s){if(s.name==="AbortError")n.status=n._userCancelled?"cancelled":"paused",n._userCancelled&&(n.error="Download cancelled.",n._userCancelled=!1);else if(n.status="error",n.error=s.message,n._writer){try{await n._writer.abort?.()??n._writer.close()}catch{}n._writer=null}renderDownloadTray()}}window.resumeDownload=async function(e){const n=decodeURIComponent(e),o=activeDownloads.get(n);if(o){if(o.status==="cancelled"&&(o.error=null,o.speed=null,o.eta=null,o._writer=null,o._resumeFrom=0,o.bytesReceived=0,o.totalSize=null,o._chunks=[],o._isZip)){activeDownloads.delete(n),renderDownloadTray();const i=n.startsWith("__zip__")?n.slice(7):n;window.downloadFolderZip(i);return}if(!o._isZip)try{const i=await mintDownloadToken(n),c=n.split("/").map(encodeURIComponent).join("/");o._dlUrl=`${API_BASE_URL}/api/v1/download${c}?dl_token=${encodeURIComponent(i.download_token)}`;const s=i.bytes_confirmed||0;s<o._resumeFrom&&(o._resumeFrom=s)}catch(i){showMessage(t("im_resume_failed"),i.message);return}if(o.error=null,o.speed=null,o.eta=null,o._isZip&&!o._writer&&o._mode==="streamsaver")try{const i=streamSaver.createWriteStream(o.filename);o._writer=i.getWriter()}catch{o._mode="blob",o._writer=null}o._writer=o._isZip?o._writer:null,await _runDownload(n,o)}},window.cancelDownload=function(e){try{e=decodeURIComponent(e)}catch{}const n=activeDownloads.get(e);n&&(n._userCancelled=!0,n._abort?.abort(),n._isZip&&n._jobId&&!n._dlUrl&&fetchWithFallback(`${API_BASE_URL}/api/v1/zip_status/${n._jobId}`,{method:"DELETE",headers:n._authHeader||{}}).catch(()=>{}),n._writer&&(n._writer.abort?.().catch(()=>{}),n._writer=null),n._fileHandle=null),activeDownloads.delete(e),renderDownloadTray()},window.downloadFolderZip=async function(e){const n="__zip__"+e;if(activeDownloads.has(n)){renderDownloadTray();return}const i=(e.split("/").filter(Boolean).pop()||"download")+".zip",c=`${API_BASE_URL}/api/v1/zip_meta${e.split("/").map(encodeURIComponent).join("/")}`,s=authToken?{Authorization:`Bearer ${authToken}`}:{},a={filename:i,totalSize:null,bytesReceived:0,status:"downloading",speed:null,eta:null,error:null,_writer:null,_abort:new AbortController,_resumeFrom:0,_chunks:[],_mode:"native",_dlUrl:null,_path:n,_isZip:!0,_authHeader:s,_needsHashing:!1,_jobId:null};activeDownloads.set(n,a),renderDownloadTray();let l;try{const g=await fetchWithFallback(c,{headers:s,signal:a._abort.signal});if(l=await g.json(),!g.ok)throw new Error(l.error||`HTTP ${g.status}`)}catch(g){a.status=g.name==="AbortError"?a._userCancelled?"cancelled":"paused":"error",a.error=g.name==="AbortError"?null:g.message,renderDownloadTray();return}a._jobId=l.job_id;const r=`${API_BASE_URL}${l.poll_url}`;renderDownloadTray();let p=null;for(;;){if(a._abort.signal.aborted){a.status=a._userCancelled?"cancelled":"paused",renderDownloadTray();return}if(await new Promise(b=>{const x=setTimeout(b,1e3);a._abort.signal.addEventListener("abort",()=>{clearTimeout(x),b()},{once:!0})}),a._abort.signal.aborted){a.status=a._userCancelled?"cancelled":"paused",renderDownloadTray();return}let g;try{const b=await fetchWithFallback(r,{headers:s,signal:a._abort.signal});if(g=await b.json(),!b.ok)throw new Error(g.error||`HTTP ${b.status}`)}catch(b){if(b.name==="AbortError")continue;a.status="error",a.error=b.message,renderDownloadTray();return}if(g.status==="error"){a.status="error",a.error=g.error||"Server error building archive",renderDownloadTray();return}if(g.status==="scanning"){const b=g.progress??0,x=g.total;a._needsHashing=!0,a._scanProgress={prog:b,total:x},renderDownloadTray();continue}if(g.status==="ready"){p=g;break}}a._needsHashing=!!p.needs_hashing,a.totalSize=p.size||null,a.filename=p.filename||a.filename,a.error=p.missing&&p.missing.length>0?t("zip_skipped_tray",{n:p.missing.length}):null;const f=`${API_BASE_URL}${p.url}`,d=authToken?`${f}?token=${encodeURIComponent(authToken)}`:f,u=document.createElement("a");if(u.href=d,u.download=a.filename,u.style.display="none",document.body.appendChild(u),p.missing&&p.missing.length>0){const g=p.missing.map(x=>`<li style="font-family:monospace;font-size:12px">${escapeHtml(x)}</li>`).join(""),b=document.createElement("div");if(b.className="modal-overlay",b.innerHTML=`<div class="modal-content" style="max-width:480px">
            <h3 style="font-size:16px;font-weight:700;margin-bottom:8px">${escapeHtml(t("zip_skipped_title",{n:p.missing.length}))}</h3>
            <p style="font-size:13px;color:#64748b;margin-bottom:10px">${escapeHtml(t("zip_skipped_body"))}</p>
            <ul style="max-height:200px;overflow-y:auto;padding-left:18px;margin-bottom:16px">${g}</ul>
            <div style="display:flex;gap:8px;justify-content:flex-end">
                <button id="zip-missing-cancel" class="btn" style="background:#e2e8f0;color:#1e293b">${escapeHtml(t("cancel"))}</button>
                <button id="zip-missing-ok" class="btn">${escapeHtml(t("zip_download_anyway"))}</button>
            </div>
        </div>`,document.body.appendChild(b),await new Promise(x=>{b.querySelector("#zip-missing-ok").addEventListener("click",()=>{b.remove(),x(!0)}),b.querySelector("#zip-missing-cancel").addEventListener("click",()=>{b.remove(),x(!1),a.status="cancelled",renderDownloadTray()})}).then(x=>{}),a.status==="cancelled")return}u.click(),document.body.removeChild(u),a.status="done",renderDownloadTray(),_watchZipReport(p.session_id,a);const m=getTrayDismissDelay();m>0&&setTimeout(()=>{activeDownloads.delete(n),renderDownloadTray()},m)};function _watchZipReport(e,n){if(!e)return;const o=`${API_BASE_URL}/api/v1/zip_stream/${e}/report`,i=Date.now(),c=async()=>{let s;try{const a=await fetchWithFallback(o,{headers:authToken?{Authorization:`Bearer ${authToken}`}:{}});if(a.status===404||a.status===403)return;s=a.ok?await a.json():null}catch{s=null}if(s&&s.finished){if(s.vanished&&s.vanished.length){n.error=t("zip_vanished_tray",{n:s.vanished.length}),renderDownloadTray();const a=s.vanished.map(l=>`<li style="font-family:monospace;font-size:12px">${escapeHtml(l)}</li>`).join("");showMessage(t("zip_vanished_title",{n:s.vanished.length}),`${escapeHtml(t("zip_vanished_body",{name:n.filename||""}))}
                     <ul tabindex="0" style="max-height:200px;overflow-y:auto;padding-left:18px;margin-top:8px">${a}</ul>`,!0)}return}Date.now()-i<24*3600*1e3&&setTimeout(c,5e3)};setTimeout(c,5e3)}function _mimeForExt(e){return{mp4:"video/mp4",webm:"video/webm",mkv:"video/x-matroska",mp3:"audio/mpeg",flac:"audio/flac",wav:"audio/wav",m4a:"audio/mp4",jpg:"image/jpeg",jpeg:"image/jpeg",png:"image/png",gif:"image/gif",webp:"image/webp",svg:"image/svg+xml",pdf:"application/pdf",zip:"application/zip",tar:"application/x-tar",txt:"text/plain",md:"text/markdown",json:"application/json",js:"text/javascript",css:"text/css",html:"text/html"}[e.toLowerCase()]||null}function logging_warn(...e){console.warn("[FluxDrop]",...e)}const activeDownloads=new Map;async function mintDownloadToken(e){return await apiCall("/api/v1/download_token","POST",{path:e})}function renderDownloadTray(){let e=document.getElementById("dl-tray");if(e||(e=document.createElement("div"),e.id="dl-tray",e.style.cssText=`
            position:fixed; bottom:0; right:1rem; width:340px; max-height:60vh;
            overflow-y:auto; background:#1e293b; border-radius:12px 12px 0 0;
            box-shadow:0 -4px 24px rgba(0,0,0,0.4); z-index:900; /* below dialogs (.modal-overlay 1000+) */
            font-family:Inter,sans-serif; font-size:13px; color:#e2e8f0;
        `,document.body.appendChild(e),e.classList.add("fd-tray-in"),e.addEventListener("animationend",()=>e.classList.remove("fd-tray-in"),{once:!0})),activeDownloads.size===0){e.innerHTML.trim()!==""&&window.fdCollapseTray(e).then(()=>{activeDownloads.size===0&&(e.innerHTML="")});return}e.classList.remove("fd-tray-closing");let n=e.querySelector(".dl-tray-header");n||(n=document.createElement("div"),n.className="dl-tray-header",n.style.cssText="padding:10px 14px 6px;font-weight:700;font-size:14px;border-bottom:1px solid #334155;display:flex;justify-content:space-between;align-items:center;",n.innerHTML='<span class="dl-count"></span><span style="cursor:pointer;opacity:.6" id="dl-tray-close">✕</span>',e.prepend(n),n.querySelector("#dl-tray-close").addEventListener("click",async()=>{await window.fdCollapseTray(e),e.innerHTML=""})),n.querySelector(".dl-count").textContent=t("tray_downloads",{n:activeDownloads.size}),e.querySelectorAll(".dl-row").forEach(o=>{activeDownloads.has(o.dataset.dlPath)||o.remove()});for(const[o,i]of activeDownloads){const c=i.totalSize?Math.round(i.bytesReceived/i.totalSize*100):0,s=formatBytes(i.bytesReceived),a=i.totalSize?formatBytes(i.totalSize):"?",l=i.filename||o.split("/").pop(),r=o.replace(/\\/g,"\\\\").replace(/"/g,'\\"');let p=e.querySelector(`.dl-row[data-dl-path="${CSS.escape(o)}"]`);if(!p){p=document.createElement("div"),p.className="dl-row",p.dataset.dlPath=o,p.style.cssText="padding:10px 14px;border-bottom:1px solid #1e293b",p.innerHTML=`
                <div style="display:flex;justify-content:space-between;margin-bottom:4px">
                    <span class="dl-name" title="${escapeHtml(l)}"
                        style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:180px"></span>
                    <span class="dl-bytes" style="color:#94a3b8"></span>
                </div>
                <div style="background:#334155;border-radius:4px;height:6px;margin-bottom:6px">
                    <div class="dl-bar"
                        style="background:#2563eb;height:6px;border-radius:4px;width:0%;transition:width .3s"></div>
                </div>
                <div style="display:flex;justify-content:space-between;align-items:center">
                    <span class="dl-status" style="color:#64748b"></span>
                    <div class="dl-actions"></div>
                </div>`,e.appendChild(p),requestAnimationFrame(()=>{e.scrollTop=e.scrollHeight});const y=p.querySelector(".dl-actions"),k=document.createElement("button");k.textContent=t("cancel"),k.style.cssText="background:#dc2626;color:#fff;border:none;border-radius:5px;padding:2px 8px;cursor:pointer;font-size:11px",k.addEventListener("click",()=>cancelDownload(o));const h=document.createElement("button");h.textContent=t("dl_resume"),h.style.cssText="background:#2563eb;color:#fff;border:none;border-radius:5px;padding:2px 8px;cursor:pointer;font-size:11px",h.addEventListener("click",()=>resumeDownload(encodeURIComponent(o)));const v=document.createElement("button");v.textContent=t("cancel"),v.style.cssText="background:#64748b;color:#fff;border:none;border-radius:5px;padding:2px 8px;cursor:pointer;font-size:11px;margin-left:4px",v.addEventListener("click",()=>cancelDownload(o));const _=document.createElement("button");_.textContent=t("dl_dismiss"),_.style.cssText="background:#64748b;color:#fff;border:none;border-radius:5px;padding:2px 8px;cursor:pointer;font-size:11px",_.addEventListener("click",()=>{activeDownloads.delete(o),renderDownloadTray()}),p._btns={cancelBtn:k,resumeBtn:h,abortBtn:v,dismissBtn:_,actionsDiv:y}}const f={downloading:"⬇",paused:"⏸",error:"⚠",done:"✅",cancelled:"🚫"};p.querySelector(".dl-name").textContent=(f[i.status]||"")+" "+l,p.querySelector(".dl-bytes").textContent=`${s} / ${a}`;const d=p.querySelector(".dl-bar");d.style.width=c+"%",d.style.background=i._retrying?"#f59e0b":"#3b82f6",d.style.animation=i._retrying?"fd-retry-pulse 1s ease-in-out infinite":"";let u=i.status;if(i.status==="downloading"){const y=[];if(i.speed!=null&&y.push(formatSpeed(i.speed)),i.eta!=null&&y.push(t("tray_eta",{t:formatEta(i.eta)})),y.length)u=y.join(" · ");else if(i._retrying&&i.error)u="🔄 "+i.error;else if(i._isZip&&!i._dlUrl){const k=i._scanProgress,h=k&&k.total?t("dl_scan_hint",{done:k.prog,total:k.total}):"";u=(i._needsHashing?t("dl_hashing"):t("dl_building"))+h}else i._mode==="native"?u=t("dl_via_browser"):u=""}else i.status==="error"?u="⚠ "+(i.error||t("tray_failed")):i.status==="cancelled"?u=i.error||t("dl_cancelled"):i.status==="paused"?u=t("dl_paused"):i.status==="done"&&(u=t("tray_done"));p.querySelector(".dl-status").textContent=u;const{actionsDiv:m,cancelBtn:g,resumeBtn:b,abortBtn:x,dismissBtn:w}=p._btns;m.innerHTML="",i.status==="downloading"?m.appendChild(g):i.status==="paused"||i.status==="error"?(m.appendChild(b),m.appendChild(x)):i.status==="cancelled"?(m.appendChild(b),m.appendChild(w)):i.status==="done"&&m.appendChild(w)}}const EXT_IMAGE=new Set(["jpg","jpeg","png","gif","webp","bmp","svg","ico","avif","tiff","tif"]),EXT_IMAGE_HEIC=new Set(["heic","heif"]),EXT_VIDEO=new Set(["mp4","webm","ogg","ogv","mov","m4v","mkv","avi"]),EXT_AUDIO=new Set(["mp3","wav","flac","aac","ogg","oga","m4a","opus","weba"]),EXT_TEXT=new Set(["txt","js","ts","jsx","tsx","py","sh","bash","json","xml","yaml","yml","toml","ini","cfg","conf","html","htm","css","scss","less","csv","log","env","rs","go","c","cpp","h","java","rb","php","swift","kt","sql","r","lua"]),EXT_MARKDOWN=new Set(["md","markdown","mdown","mkd"]),EXT_ARCHIVE=new Set(["zip","tar","gz","tgz","bz2","tbz2","xz","txz","7z","rar","zst","lz4","lzma","cab","iso","dmg","pkg","deb","rpm"]),EXT_PDF=new Set(["pdf"]);function fileCategory(e){const n=(e.split(".").pop()||"").toLowerCase();return EXT_IMAGE.has(n)?"image":EXT_IMAGE_HEIC.has(n)?"heic":EXT_VIDEO.has(n)?"video":EXT_AUDIO.has(n)?"audio":EXT_MARKDOWN.has(n)?"markdown":EXT_PDF.has(n)?"pdf":EXT_TEXT.has(n)?"text":EXT_ARCHIVE.has(n)?"archive":"binary"}let _heic2anyLoaded=!1;function _loadHeic2any(){return _heic2anyLoaded?Promise.resolve():new Promise((e,n)=>{const o=document.createElement("script");o.src="/fluxdrop_pp/assets/heic2any.min.js",o.onload=()=>{_heic2anyLoaded=!0,e()},o.onerror=()=>n(new Error("Failed to load heic2any")),document.head.appendChild(o)})}let _jszipLoaded=!1;function _loadJSZip(){return _jszipLoaded?Promise.resolve():new Promise((e,n)=>{const o=document.createElement("script");o.src="/fluxdrop_pp/assets/jszip.min.js",o.onload=()=>{_jszipLoaded=!0,e()},o.onerror=()=>n(new Error("Failed to load JSZip")),document.head.appendChild(o)})}let _untarLoaded=!1;function _loadUntar(){return _untarLoaded?Promise.resolve():new Promise((e,n)=>{const o=document.createElement("script");o.src="/fluxdrop_pp/assets/untar.min.js",o.onload=()=>{_untarLoaded=!0,e()},o.onerror=()=>n(new Error("Failed to load js-untar")),document.head.appendChild(o)})}let _markedLoaded=!1;function _loadMarked(){return _markedLoaded?Promise.resolve():new Promise((e,n)=>{const o=document.createElement("script");o.src="/fluxdrop_pp/assets/marked.min.js",o.onload=()=>{_markedLoaded=!0,e()},o.onerror=()=>n(new Error("Failed to load marked.js")),document.head.appendChild(o)})}function _mdParseAndSanitize(e){const n=/^(\s{0,3})(#{1,6}\s|```|~~~|>|[-*_]{3,}[ \t]*$|<\/?[a-zA-Z]|[-*+]\s|\d+[.)]\s|\|)/,o=/^(\s{0,3})(>|[-*+]\s|\d+[.)]\s)/,i=e.split(`
`),c=[];let s=!1;for(let m=0;m<i.length;m++){const g=i[m],b=i[m+1];/^\s{0,3}(`{3,}|~{3,})/.test(g)&&(s=!s),c.push(g),!s&&g.trim()!==""&&b!==void 0&&b.trim()!==""&&(!n.test(g)||o.test(g))&&!n.test(b)&&!g.endsWith("  ")&&!g.endsWith("\\")&&(i[m+1]=g+" "+b,c[c.length-1]="")}const a=c.join(`
`);marked.use({gfm:!0,breaks:!1});const l=marked.parse(a),r=new Set(["p","br","hr","h1","h2","h3","h4","h5","h6","strong","em","del","code","pre","blockquote","ul","ol","li","table","thead","tbody","tr","th","td","a","img","input"]),p={a:new Set(["href","title"]),img:new Set(["src","alt","title","width","height"]),input:new Set(["type","checked","disabled"]),th:new Set(["align"]),td:new Set(["align"]),code:new Set(["class"]),pre:new Set(["class"])},f=/^(https?:|mailto:|#|\/)/i,d=document.createElement("div");d.innerHTML=l;function u(m){if(m.nodeType===Node.TEXT_NODE)return;if(m.nodeType!==Node.ELEMENT_NODE){m.remove();return}const g=m.tagName.toLowerCase();if(!r.has(g)){m.replaceWith(...m.childNodes);return}const b=p[g]||new Set;for(const x of[...m.attributes]){if(!b.has(x.name)){m.removeAttribute(x.name);continue}(x.name==="href"||x.name==="src")&&!f.test(x.value)&&m.removeAttribute(x.name)}g==="a"&&(m.setAttribute("target","_blank"),m.setAttribute("rel","noopener noreferrer")),g==="input"&&m.setAttribute("disabled",""),m.childNodes.forEach(u)}return d.childNodes.forEach(u),d.innerHTML}function _renderMarkdown(e,n){e.classList.add("fd-md-body"),e.innerHTML="";const o=document.createElement("div");if(o.className="md-preview",o.setAttribute("data-fd-notranslate",""),o.style.cssText="color:#e2e8f0;font-size:15px;line-height:1.75;padding:1.25rem 1.5rem;overflow-y:auto;max-height:70vh",o.innerHTML=_mdParseAndSanitize(n),!document.getElementById("md-preview-style")){const i=document.createElement("style");i.id="md-preview-style",i.textContent=`
            .md-preview h1,.md-preview h2,.md-preview h3,
            .md-preview h4,.md-preview h5,.md-preview h6 {
                color:#93c5fd;font-weight:700;margin:1.25em 0 .5em;
                border-bottom:1px solid rgba(148,163,184,.2);padding-bottom:.25em }
            .md-preview h1{font-size:1.6em} .md-preview h2{font-size:1.35em}
            .md-preview h3{font-size:1.15em}
            .md-preview p{margin:.6em 0}
            .md-preview a{color:#60a5fa;text-decoration:underline}
            .md-preview a:hover{color:#93c5fd}
            .md-preview strong{color:#f1f5f9;font-weight:700}
            .md-preview em{color:#cbd5e1;font-style:italic}
            .md-preview del{color:#64748b}
            .md-preview code{background:#1e293b;color:#7dd3fc;padding:1px 5px;
                border-radius:4px;font-family:ui-monospace,monospace;font-size:13px}
            .md-preview pre{background:#0f172a;border:1px solid #1e293b;border-radius:8px;
                padding:1rem;overflow-x:auto;margin:.75em 0}
            .md-preview pre code{background:none;padding:0;color:#e2e8f0;font-size:13px}
            .md-preview blockquote{border-left:3px solid #3b82f6;margin:.75em 0;
                padding:.4em .75em .4em 1rem;background:rgba(59,130,246,.08);border-radius:0 6px 6px 0}
            .md-preview blockquote p{margin:0;color:#94a3b8}
            .md-preview hr{border:none;border-top:1px solid #334155;margin:1.25em 0}
            .md-preview ul,.md-preview ol{padding-left:1.5em;margin:.5em 0}
            .md-preview li{margin:.2em 0}
            .md-preview li input[type=checkbox]{margin-right:.4em;accent-color:#3b82f6}
            .md-preview table{border-collapse:collapse;width:100%;margin:.75em 0;font-size:14px}
            .md-preview th,.md-preview td{border:1px solid #334155;padding:6px 12px;text-align:left}
            .md-preview th{background:#1e293b;color:#93c5fd;font-weight:600}
            .md-preview tr:nth-child(even) td{background:rgba(255,255,255,.03)}
            .md-preview img{max-width:100%;border-radius:6px;margin:.5em 0}
        `,document.head.appendChild(i)}e.appendChild(o)}let _previewAbortCtrl=null;async function _fetchBlobWithProgress(e,n,o){const i=e.headers.get("Content-Length"),c=i?parseInt(i):0;if(!c||!e.body)return e.blob();const s="fd-preview-progress-"+Date.now();o.innerHTML=`
        <div style="width:100%;max-width:700px;margin:0 auto">
            <div style="width:100%;aspect-ratio:16/10;border-radius:8px;
                background:linear-gradient(90deg,#1e293b 25%,#334155 50%,#1e293b 75%);
                background-size:200% 100%;animation:fd-shimmer 1.4s infinite;margin-bottom:12px"></div>
            <div style="background:#334155;border-radius:4px;height:5px;overflow:hidden">
                <div id="${s}" style="height:100%;border-radius:4px;background:#2563eb;width:0%;transition:width .15s"></div>
            </div>
            <div id="${s}-label" style="text-align:center;font-size:12px;color:#64748b;margin-top:6px">0%</div>
        </div>`;const a=e.body.getReader(),l=[];let r=0;for(;;){const{done:d,value:u}=await a.read();if(n&&n.aborted)throw new DOMException("Aborted","AbortError");if(d)break;l.push(u),r+=u.byteLength;const m=Math.min(100,Math.round(r/c*100)),g=document.getElementById(s),b=document.getElementById(s+"-label");g&&(g.style.width=m+"%"),b&&(b.textContent=m+"%  ("+formatBytes(r)+" / "+formatBytes(c)+")")}const p=new Uint8Array(r);let f=0;for(const d of l)p.set(d,f),f+=d.byteLength;return new Blob([p],{type:e.headers.get("Content-Type")||"application/octet-stream"})}async function _previewTrashFile(e,n,o){_previewAbortCtrl&&_previewAbortCtrl.abort(),_previewAbortCtrl=new AbortController;const i=_previewAbortCtrl.signal,c=document.getElementById("preview-modal"),s=document.getElementById("preview-title"),a=document.getElementById("preview-body"),l=document.getElementById("preview-download-btn");s.textContent=n,a.innerHTML=_loadingHtml("2rem"),l.style.display="none",c.classList.remove("hidden");const r=`${API_BASE_URL}/api/v1/trash/${e}/file`+(o?`?path=${encodeURIComponent(o)}`:"");try{const p=fileCategory(n);if(["image","heic","pdf","text","markdown","audio","video"].includes(p)){const f=await fetchWithFallback(r,{signal:i,headers:authToken?{Authorization:`Bearer ${authToken}`}:{}});if(!f.ok)throw new Error(`HTTP ${f.status}`);a.innerHTML=`<div style="width:100%;max-width:700px;margin:0 auto;
                aspect-ratio:16/10;border-radius:8px;
                background:linear-gradient(90deg,#1e293b 25%,#334155 50%,#1e293b 75%);
                background-size:200% 100%;animation:fd-shimmer 1.4s infinite"></div>`;const d=await f.blob();if(i.aborted){URL.revokeObjectURL(URL.createObjectURL(d));return}const u=URL.createObjectURL(d),m=()=>{URL.revokeObjectURL(u)};if(p==="image"||p==="heic")a.innerHTML=`<img src="${u}" alt="${escapeHtml(n)}"
                    style="max-width:100%;max-height:70vh;border-radius:8px;display:block;margin:0 auto">`;else if(p==="video")a.innerHTML=`<video controls autoplay style="max-width:100%;max-height:70vh;
                    border-radius:8px;display:block;margin:0 auto;background:#000">
                    <source src="${u}">Your browser doesn't support this video format.</video>`;else if(p==="audio")a.innerHTML=`<div style="padding:2rem 1rem;text-align:center">
                    <div style="font-size:4rem;margin-bottom:1rem">🎵</div>
                    <div style="color:#94a3b8;margin-bottom:1.5rem;font-size:15px">${escapeHtml(n)}</div>
                    <audio controls autoplay style="width:100%"><source src="${u}"></audio></div>`;else if(p==="pdf")a.innerHTML=`<iframe src="${u}"
                    style="width:100%;height:65vh;border:none;border-radius:8px;background:#1e293b;opacity:0;transition:opacity .2s"
                    title="${escapeHtml(n)}"></iframe>`,_fadeInWhenLoaded(a.querySelector("iframe"));else{const b=await d.text();if(p==="markdown")await _loadMarked(),_renderMarkdown(a,b);else{const x=(n.split(".").pop()||"").toLowerCase();a.innerHTML=`<pre class="lang-${x}">${escapeHtml(b.slice(0,5e4))}${b.length>5e4?`

… (truncated)`:""}</pre>`}}const g=window.closePreview;window.closePreview=function(){m(),window.closePreview=g,g()},l.style.display="none"}else a.innerHTML=`<div style="padding:3rem 1rem;text-align:center">
                <div style="font-size:3.5rem;margin-bottom:1rem">📄</div>
                <div style="color:#94a3b8;margin-bottom:1rem">${escapeHtml(n)}</div>
                <p style="color:#64748b;font-size:14px">No preview available. Restore the file to download it.</p>
            </div>`}catch(p){if(p.name==="AbortError")return;a.innerHTML=`<p style="color:#ef4444;padding:2rem;text-align:center">Preview failed: ${escapeHtml(String(p))}</p>`}}window.closePreview=function(){const e=document.getElementById("preview-modal");if(e.classList.contains("hidden")||e.dataset.fdClosing)return;_previewAbortCtrl&&(_previewAbortCtrl.abort(),_previewAbortCtrl=null),e.dataset.fdClosing="1",e.classList.add("fd-overlay-closing");const n=e.querySelector(".preview-modal-content");n&&n.classList.add("fd-panel-closing");let o=!1;const i=()=>{if(o)return;o=!0,e.classList.remove("fd-overlay-closing"),n&&n.classList.remove("fd-panel-closing"),delete e.dataset.fdClosing,e.classList.add("hidden");const c=document.getElementById("preview-body");c.querySelectorAll("video,audio").forEach(s=>{s.pause(),Array.from(s.querySelectorAll("source")).forEach(a=>a.remove()),s.removeAttribute("src"),s.load()}),c.innerHTML="",document.getElementById("preview-download-btn").style.display="none"};e.addEventListener("animationend",i,{once:!0}),setTimeout(i,200)};function _renderArchiveTree(e,n,o){if(!n.length){e.innerHTML=`<div style="padding:2rem;text-align:center;color:#94a3b8">${t("archive_empty")}</div>`;return}function i(r){const p={children:Object.create(null),files:[]};for(const f of r){const d=f.name.replace(/\\/g,"/").replace(/\/$/,"").split("/");if(f.isDir||d.length>1){let u=p;const m=f.isDir?d:d.slice(0,-1);for(const g of m)u.children[g]||(u.children[g]={children:Object.create(null),files:[]}),u=u.children[g];f.isDir||u.files.push({name:d[d.length-1],size:f.size})}else p.files.push({name:f.name,size:f.size})}return p}function c(r,p){let f="";const d=p*16;for(const[u,m]of Object.entries(r.children).sort(([g],[b])=>g.localeCompare(b)))f+=`<div style="display:flex;align-items:center;gap:6px;padding:3px 8px 3px ${8+d}px;
                         border-radius:5px;cursor:default" class="arc-dir-row"
                         onmouseenter="this.style.background='rgba(255,255,255,.05)'"
                         onmouseleave="this.style.background=''">
                <span style="font-size:13px;flex-shrink:0">📁</span>
                <span style="font-size:13px;color:#93c5fd;font-weight:500;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${escapeHtml(u)}</span>
            </div>
            ${c(m,p+1)}`;for(const u of r.files.sort((m,g)=>m.name.localeCompare(g.name))){const m=u.size!=null?`<span style="font-size:11px;color:#64748b;flex-shrink:0;margin-left:auto;padding-left:8px">${formatBytes(u.size)}</span>`:"";f+=`<div style="display:flex;align-items:center;gap:6px;padding:3px 8px 3px ${8+d}px;
                         border-radius:5px;cursor:default"
                         onmouseenter="this.style.background='rgba(255,255,255,.05)'"
                         onmouseleave="this.style.background=''">
                <span style="font-size:13px;flex-shrink:0">📄</span>
                <span style="font-size:13px;color:#e2e8f0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${escapeHtml(u.name)}</span>
                ${m}
            </div>`}return f}const s=i(n),a=n.filter(r=>!r.isDir).length,l=n.filter(r=>r.isDir).length;e.innerHTML=`
        <div style="padding:10px 12px;border-bottom:1px solid rgba(255,255,255,.08);
                    display:flex;align-items:center;justify-content:space-between">
            <span style="font-size:12px;color:#94a3b8">
                ${escapeHtml(t("arc_counts",{files:a,dirs:l}))}
            </span>
            <span style="font-size:11px;color:#475569">${escapeHtml(t("file_modal_info_archive_file_table"))}</span>
        </div>
        <div style="overflow:auto;max-height:60vh;padding:6px 4px;font-family:ui-monospace,monospace">
            ${c(s,0)}
        </div>`}function _fadeInWhenLoaded(e){if(!e)return;const n=()=>{e.style.opacity="1"};e.addEventListener("load",n,{once:!0}),setTimeout(n,1500)}window.previewFile=async function(e){_previewAbortCtrl&&_previewAbortCtrl.abort(),_previewAbortCtrl=new AbortController;const n=_previewAbortCtrl.signal,o=e.split("/").pop(),i=fileCategory(e),c=document.getElementById("preview-modal"),s=document.getElementById("preview-title"),a=document.getElementById("preview-body"),l=document.getElementById("preview-download-btn");s.textContent=o,a.innerHTML='<p style="color:#64748b;padding:2rem;text-align:center">Connecting…</p>',l.style.display="none",c.classList.remove("hidden");try{const r=await mintDownloadToken(e),p=`/api/v1/download${encodePath(e)}`,f=`${API_BASE_URL}${p}?dl_token=${encodeURIComponent(r.download_token)}`;if(i==="image"){a.innerHTML=`<div style="width:100%;max-width:700px;margin:0 auto;
                aspect-ratio:16/10;border-radius:8px;
                background:linear-gradient(90deg,#1e293b 25%,#334155 50%,#1e293b 75%);
                background-size:200% 100%;animation:fd-shimmer 1.4s infinite"></div>`,a.innerHTML='<p style="color:#64748b;padding:2rem;text-align:center">Fetching an image…</p>';const d=await fetchWithFallback(f,{signal:n,...authToken?{headers:{Authorization:`Bearer ${authToken}`}}:{}});if(!d.ok)throw new Error(`HTTP ${d.status}`);const u=await _fetchBlobWithProgress(d,n,a),m=URL.createObjectURL(u);if(n.aborted){URL.revokeObjectURL(m);return}a.innerHTML=`<img src="${m}" alt="${escapeHtml(o)}"
                style="max-width:100%;max-height:70vh;border-radius:8px;display:block;margin:0 auto">`;const g=window.closePreview;window.closePreview=function(){URL.revokeObjectURL(m),window.closePreview=g,g()},l.style.display="inline-flex",l.onclick=()=>downloadFile(e)}else if(i==="heic"){a.innerHTML='<p style="color:#94a3b8;padding:2rem;text-align:center">Decoding HEIC…</p>',await _loadHeic2any();const d=await fetchWithFallback(f,{signal:n,...authToken?{headers:{Authorization:`Bearer ${authToken}`}}:{}});if(!d.ok)throw new Error(`HTTP ${d.status}`);const u=await d.blob(),m=await heic2any({blob:u,toType:"image/jpeg",quality:.85}),g=URL.createObjectURL(m);a.innerHTML=`<img src="${g}" alt="${escapeHtml(o)}"
                style="max-width:100%;max-height:70vh;border-radius:8px;display:block;margin:0 auto">`;const b=window.closePreview;window.closePreview=function(){URL.revokeObjectURL(g),window.closePreview=b,b()},l.style.display="inline-flex",l.onclick=()=>downloadFile(e)}else if(i==="video")a.innerHTML=`<video controls autoplay style="max-width:100%;max-height:70vh;border-radius:8px;display:block;margin:0 auto;background:#000"><source src="${f}">Your browser doesn't support this video format.</video>`,l.style.display="inline-flex",l.onclick=()=>downloadFile(e);else if(i==="audio")a.innerHTML=`<div style="padding:2rem 1rem;text-align:center"><div style="font-size:4rem;margin-bottom:1rem">🎵</div><div style="color:#94a3b8;margin-bottom:1.5rem;font-size:15px">${escapeHtml(o)}</div><audio controls autoplay style="width:100%"><source src="${f}">Your browser doesn't support audio playback.</audio></div>`,l.style.display="inline-flex",l.onclick=()=>downloadFile(e);else if(i==="markdown"){a.innerHTML='<p style="color:#94a3b8;padding:2rem;text-align:center">Rendering…</p>',await _loadMarked();const d=await fetchWithFallback(f,{signal:n,...authToken?{headers:{Authorization:`Bearer ${authToken}`}}:{}});if(!d.ok)throw new Error(`HTTP ${d.status}`);const u=await d.text();_renderMarkdown(a,u),l.style.display="inline-flex",l.onclick=()=>downloadFile(e)}else if(i==="text"){const d=await fetchWithFallback(f,{signal:n,...authToken?{headers:{Authorization:`Bearer ${authToken}`}}:{}});if(!d.ok)throw new Error(`HTTP ${d.status}`);const u=await d.text(),m=(e.split(".").pop()||"").toLowerCase();a.innerHTML=`<pre class="lang-${m}">${escapeHtml(u.slice(0,5e4))}${u.length>5e4?`

… (truncated)`:""}</pre>`,l.style.display="inline-flex",l.onclick=()=>downloadFile(e)}else if(i==="pdf"){a.innerHTML='<p style="color:#64748b;padding:2rem;text-align:center">Fetching a PDF…</p>';const d=await fetchWithFallback(f,{signal:n,...authToken?{headers:{Authorization:`Bearer ${authToken}`}}:{}});if(!d.ok)throw new Error(`HTTP ${d.status}`);const u=await d.blob();if(n.aborted)return;const m=new Blob([u],{type:"application/pdf"}),g=URL.createObjectURL(m);a.innerHTML=`<iframe
                src="${g}"
                style="width:100%;height:65vh;border:none;border-radius:8px;background:#1e293b;opacity:0;transition:opacity .2s"
                title="${escapeHtml(o)}">
                <p style="color:#94a3b8;padding:2rem;text-align:center">
                    Your browser cannot display PDFs inline.
                </p>
            </iframe>`,_fadeInWhenLoaded(a.querySelector("iframe"));const b=window.closePreview;window.closePreview=function(){URL.revokeObjectURL(g),window.closePreview=b,b()},l.style.display="inline-flex",l.onclick=()=>{closePreview(),downloadFile(e)}}else if(i==="archive"){const d=(e.split(".").pop()||"").toLowerCase();a.innerHTML='<p style="color:#94a3b8;padding:2rem;text-align:center">Reading archive…</p>';const u=d==="zip",m=["tar","gz","tgz"].includes(d),g=["bz2","tbz2","xz","txz","7z","rar","zst","lz4","lzma","cab","iso","dmg","pkg","deb","rpm"].includes(d),b={bz2:"bzip2",tbz2:"bzip2 tar",xz:"XZ",txz:"XZ tar","7z":"7-Zip",rar:"RAR",zst:"Zstandard",lz4:"LZ4",lzma:"LZMA",cab:"Windows Cabinet",iso:"Disc Image",dmg:"macOS Disk Image",pkg:"Package",deb:"Debian Package",rpm:"RPM Package"};if(g){const x=b[d]||"."+d.toUpperCase();a.innerHTML=`<div style="padding:3rem 1rem;text-align:center">
                    <div style="font-size:3rem;margin-bottom:1rem">🗜</div>
                    <div style="color:#94a3b8;font-weight:600;margin-bottom:4px">${escapeHtml(o)}</div>
                    <div style="color:#64748b;font-size:12px;margin-bottom:12px">${x} archive</div>
                    <p style="color:#64748b;font-size:14px">
                        In-browser preview is not available for this format.<br>
                        Download the file and extract it locally.
                    </p></div>`,l.style.display="inline-flex",l.onclick=()=>{closePreview(),downloadFile(e)}}else if(u||m)try{const x=r.download_token,w=e.split("/").map(encodeURIComponent).join("/"),y=`${API_BASE_URL}/api/v1/archive_tree${w}?dl_token=${encodeURIComponent(x)}`;let k;for(;;){const v=await fetchWithFallback(y,{signal:n,headers:authToken?{Authorization:`Bearer ${authToken}`}:{}});if(v.status===202){const _=await v.json().catch(()=>({})),$=_.total?Math.min(99,Math.floor(_.done/_.total*100)):0;let S=a.querySelector("#fd-arc-progress");if(S||(a.innerHTML=_loadingHtml("2rem")+`<p style="text-align:center;color:#94a3b8;font-size:13px;margin-top:-8px">
                                        <span id="fd-arc-progress"></span><br>
                                        <span style="font-size:12px">${escapeHtml(t("arc_reading_hint"))}</span></p>`,S=a.querySelector("#fd-arc-progress")),S.textContent=_.queued?t("arc_waiting"):t("arc_reading",{pct:$}),await new Promise(T=>setTimeout(T,1500)),n.aborted)return;continue}if(!v.ok){const _=await v.json().catch(()=>({}));throw new Error(_.error||`HTTP ${v.status}`)}k=await v.json();break}const h=k.entries.map(v=>({name:v.name,size:v.size,isDir:v.is_dir}));_renderArchiveTree(a,h,o),k.truncated&&a.insertAdjacentHTML("afterbegin",`<p style="margin:0 0 8px;padding:6px 10px;border-radius:6px;background:#fef3c7;color:#92400e;font-size:12px">
                                ${escapeHtml(t("arc_truncated",{n:h.length,reason:k.truncated_reason||t("arc_limit_reached")}))}</p>`)}catch(x){a.innerHTML=`<p style="color:#ef4444;padding:2rem;text-align:center">
                        Archive preview failed: ${escapeHtml(String(x))}</p>`}else a.innerHTML=`<div style="padding:3rem 1rem;text-align:center">
                    <div style="font-size:3.5rem;margin-bottom:1rem">📦</div>
                    <div style="color:#94a3b8;margin-bottom:1rem">${escapeHtml(o)}</div>
                    <p style="color:#64748b;font-size:14px">No preview available for this archive type yet.</p>
                </div>`,l.style.display="inline-flex",l.onclick=()=>{closePreview(),downloadFile(e)};l.style.display="inline-flex",l.onclick=()=>downloadFile(e)}else a.innerHTML=`<div style="padding:3rem 1rem;text-align:center"><div style="font-size:3.5rem;margin-bottom:1rem">📄</div><div style="color:#94a3b8;margin-bottom:1rem">${escapeHtml(o)}</div><p style="color:#64748b;font-size:14px">No preview available for this file type yet.</p></div>`,l.style.display="inline-flex",l.onclick=()=>{closePreview(),downloadFile(e)}}catch(r){if(r.name==="AbortError")return;a.innerHTML=`<p style="color:#ef4444;padding:2rem;text-align:center">Preview failed: ${escapeHtml(String(r))}</p>`}},window.previewText=window.previewFile;let _selectedPaths=new Set,_lastClickedPath=null;window._fdKeepSelectionOnNav=!1;function _selBarGhost(){return`
    <span style="visibility:hidden;pointer-events:none;flex-shrink:0">${t("sel_bar_count",{n:0})}</span>
    <button class="btn" style="visibility:hidden;pointer-events:none;padding:3px 10px;font-size:12px" disabled>⬇ ${t("download")}</button>
    <button class="btn" style="visibility:hidden;pointer-events:none;padding:3px 10px;font-size:12px;background:#dc2626" disabled>🗑 ${t("trash")}</button>
    <button class="btn" style="visibility:hidden;pointer-events:none;padding:3px 10px;font-size:12px;background:#6b7280;margin-left:auto" disabled>✕ ${t("sel_bar_clear")}</button>`}async function _trashShareWarning(e){try{const n=(await apiCall("/api/v1/shares","GET")).shares||[],o=e.map(c=>"/"+stripInternalPrefix(c).replace(/^\/+|\/+$/g,"")),i=n.filter(c=>!c.disabled_at&&!c.target_state&&c.path&&!c.path.startsWith("/cdn")&&o.some(s=>c.path===s||c.path.startsWith(s+"/"))).length;return i?`

`+t("trash_shares_warning",{n:i}):""}catch{return""}}async function _trashSelectedPaths(e){if(!e.length)return;const n=e.length;if(!await showConfirmModal({title:t("sel_bar_delete_title",{n}),message:t("sel_bar_delete_msg",{n,days:_lastKnownRetentionDays})+await _trashShareWarning(e)}))return;_clearSelection(),_updateSelBar();let i=_lastKnownRetentionDays,c=0;for(const a of e){const l=await deleteItem(a,{skipConfirm:!0,silent:!0});l===!1?c++:l&&(i=l)}const s=e.length-c;s>0&&(_showTrashBatchNotice(s,i),showToast(t("trash_moved_toast",{n:s}))),c>0&&showToast(t("trash_delete_failed")+` (${c})`,{type:"error"}),loadDirectory(currentPath)}window.addEventListener("pointermove",e=>{e.pointerType==="mouse"&&!window._fdSawMouse&&(window._fdSawMouse=!0,_updateSelBar())},{passive:!0});function _updateSelBar(){const e=_selectedPaths.size,n=document.getElementById("fd-sel-bar");if(!n)return;const o=!window._fdSawMouse&&window.matchMedia("(pointer: coarse)").matches&&!window.matchMedia("(hover: hover)").matches;if(n.style.display=o?"none":"flex",o)return;if(e===0){n.classList.remove("fd-sel-bar-visible"),n.innerHTML=_selBarGhost(),n.onclick=null;return}n.classList.add("fd-sel-bar-visible");const i=window.matchMedia("(pointer: fine)").matches||window.matchMedia("(hover: hover)").matches;n.innerHTML=`
        <span style="color:var(--fd-accent,#3b82f6);font-weight:600;flex-shrink:0">${t("sel_bar_count",{n:e})}</span>
        ${i?`
        <label style="display:flex;align-items:center;gap:5px;font-size:12px;color:var(--fd-muted,#64748b);
                       cursor:pointer;flex-shrink:0;user-select:none" title="${t("sel_bar_keep_tooltip")}">
            <input type="checkbox" id="fd-sel-keep-chk" ${window._fdKeepSelectionOnNav?"checked":""}
                   style="width:13px;height:13px">
            📌 ${t("sel_bar_keep_label")}
        </label>`:""}
        <button data-fdsel="download" class="btn" style="padding:3px 10px;font-size:12px">⬇ ${t("download")}</button>
        <button data-fdsel="trash"    class="btn" style="padding:3px 10px;font-size:12px;background:#dc2626 !important">🗑 ${t("trash")}</button>
        <button data-fdsel="clear"    class="btn" style="padding:3px 10px;font-size:12px;background:#4b5563 !important;margin-left:auto">✕ ${t("sel_bar_clear")}</button>
    `,i&&n.querySelector("#fd-sel-keep-chk").addEventListener("change",function(){window._fdKeepSelectionOnNav=this.checked}),n.onclick=c=>{const s=c.target.closest("[data-fdsel]");if(!s)return;const a=s.dataset.fdsel;if(a==="clear"){_clearSelection(),_updateSelBar();return}if(a==="trash"){_trashSelectedPaths([..._selectedPaths]);return}if(a==="download"){_getFileRows().filter(r=>_selectedPaths.has(r.dataset.path)).forEach(r=>{r.dataset.isDir==="1"?downloadFolderZip(r.dataset.path):downloadFile(r.dataset.path)});return}}}function _doRowSelect(e,n,o){_removeContextMenu();const i=document.getElementById("fd-info-panel");i&&window.fdCloseFloatingPanel(i);const c=_getFileRows(),s=_lastClickedPath?c.findIndex(a=>a.dataset.path===_lastClickedPath):-1;if(o.shiftKey&&s>=0){const a=Math.min(s,n),l=Math.max(s,n);_selectedPaths.clear(),c.forEach((r,p)=>{const f=p>=a&&p<=l;_updateRowSelVisual(r,f),f&&_selectedPaths.add(r.dataset.path)})}else o.ctrlKey||o.metaKey?(_toggleSelect(e),_lastClickedPath=e.dataset.path):(_clearSelection(),_toggleSelect(e,!0),_lastClickedPath=e.dataset.path);_updateSelBar()}function attachRowListeners(){const e=document.getElementById("file-list");e&&(e.querySelectorAll(".fd-more-btn").forEach(n=>{n.addEventListener("click",o=>{o.stopPropagation();const i=n.closest(".fd-file-row"),c=n.getBoundingClientRect();_showContextMenu(c.left,c.bottom+4,i)})}),e.querySelectorAll(".fd-file-row").forEach((n,o)=>{n.addEventListener("click",i=>{i.target.closest("button")||_doRowSelect(n,o,i)}),n.querySelectorAll(".preview-btn, .open-btn").forEach(i=>{i.addEventListener("click",c=>{if(c.stopPropagation(),c.shiftKey||c.ctrlKey||c.metaKey){_doRowSelect(n,o,c);return}i.classList.contains("open-btn")?enterDir(i.dataset.path):previewFile(i.dataset.path)})}),n.addEventListener("dblclick",i=>{i.target.closest("button")||(_clearSelection(),_updateSelBar(),n.dataset.isDir==="1"?enterDir(n.dataset.path):previewFile(n.dataset.path))}),n.addEventListener("contextmenu",i=>{i.preventDefault(),_selectedPaths.has(n.dataset.path)||(_clearSelection(),_toggleSelect(n,!0),_lastClickedPath=n.dataset.path,_updateSelBar()),_showContextMenu(i.clientX,i.clientY,n)})}),document.body._fdSelClearBound||(document.body._fdSelClearBound=!0,document.body.addEventListener("click",n=>{n.target.closest(".fd-file-row, #fd-sel-bar, #fd-ctx-menu, .modal-overlay, .fd-profile-overlay")||_selectedPaths.size>0&&(_clearSelection(),_updateSelBar())})),e.querySelectorAll(".folder-size-cell:not([data-warm])").forEach((n,o)=>{setTimeout(()=>loadFolderSize(n),o*80)}))}function _getFileRows(){return Array.from(document.querySelectorAll("#file-list .fd-file-row"))}function _cancelPendingDotCleanup(e){e._fdSelTimeout&&(clearTimeout(e._fdSelTimeout),e._fdSelTimeout=null),e._fdSelFinish&&(e.removeEventListener("animationend",e._fdSelFinish),e._fdSelFinish=null)}function _updateRowSelVisual(e,n){const o=e.querySelector(".fd-sel-dot");if(o)if(_cancelPendingDotCleanup(o),n)o.style.display="inline-flex",o.style.background="var(--fd-accent,#3b82f6)",o.textContent="✓",o.style.color="#fff",o.classList.remove("fd-sel-dot-out"),o.offsetWidth,o.classList.add("fd-sel-dot-in"),e.style.background="var(--fd-accent-bg,#eff6ff)";else{if(o.style.display==="none")return;o.classList.remove("fd-sel-dot-in"),o.classList.add("fd-sel-dot-out"),e.style.background="";const i=()=>{o.style.display="none",o.style.background="transparent",o.textContent="",o.classList.remove("fd-sel-dot-out"),o._fdSelFinish=null,o._fdSelTimeout=null};o._fdSelFinish=i,o.addEventListener("animationend",i,{once:!0}),o._fdSelTimeout=setTimeout(i,180)}}function _toggleSelect(e,n){const o=e.dataset.path,i=n!==void 0?n:!_selectedPaths.has(o);i?_selectedPaths.add(o):_selectedPaths.delete(o),_updateRowSelVisual(e,i)}function _setRowIndeterminate(e,n){const o=e.querySelector(".fd-sel-dot");if(o)if(_cancelPendingDotCleanup(o),n)o.style.display="inline-flex",o.style.background="var(--fd-accent-dim,#93c5fd)",o.textContent="–",o.style.color="#fff",o.classList.remove("fd-sel-dot-out"),o.offsetWidth,o.classList.add("fd-sel-dot-in");else{if(o.textContent!=="–")return;o.classList.remove("fd-sel-dot-in"),o.classList.add("fd-sel-dot-out");const i=()=>{o.style.display="none",o.style.background="transparent",o.textContent="",o.classList.remove("fd-sel-dot-out"),o._fdSelFinish=null,o._fdSelTimeout=null};o._fdSelFinish=i,o.addEventListener("animationend",i,{once:!0}),o._fdSelTimeout=setTimeout(i,180)}}function _hasSelectedDescendant(e){const n=e.endsWith("/")?e:e+"/";for(const o of _selectedPaths)if(o!==e&&o.startsWith(n))return!0;return!1}function _applySelectionVisuals(){_getFileRows().forEach(e=>{const n=e.dataset.path;_selectedPaths.has(n)?_updateRowSelVisual(e,!0):e.dataset.isDir==="1"&&_hasSelectedDescendant(n)&&_setRowIndeterminate(e,!0)})}function _clearSelection(){_getFileRows().forEach(e=>_updateRowSelVisual(e,!1)),_selectedPaths.clear(),_lastClickedPath=null}function _dropSelectedUnder(e){const n=e.endsWith("/")?e:e+"/";for(const o of[..._selectedPaths])(o===e||o.startsWith(n))&&_selectedPaths.delete(o);(_lastClickedPath===e||_lastClickedPath?.startsWith(n))&&(_lastClickedPath=null)}function _removeContextMenu(){document.removeEventListener("scroll",_ctxMenuScroll),document.getElementById("fd-ctx-menu")?.remove()}function _dismissContextMenu(){document.removeEventListener("scroll",_ctxMenuScroll);const e=document.getElementById("fd-ctx-menu");e&&window.fdCloseFloatingPanel(e)}let _ctxMenuScrollY=0;function _ctxMenuScroll(){Math.abs(window.scrollY-_ctxMenuScrollY)>24&&_dismissContextMenu()}function _showContextMenu(e,n,o){_removeContextMenu();const i=o.dataset.path,c=o.dataset.isDir==="1",s=_selectedPaths.size,a=s>1&&_selectedPaths.has(i),l=document.createElement("div");l.id="fd-ctx-menu",l.style.cssText=`position:fixed;left:${e}px;top:${n}px;background:var(--fd-surface,#fff);border:1px solid var(--fd-border,#e2e8f0);border-radius:8px;box-shadow:0 6px 24px rgba(0,0,0,0.15);z-index:50000;min-width:190px;padding:4px 0;font-size:13px;overflow:hidden`;const r=(f,d,u,m)=>`<button class="fd-ctx-item" data-action="${u}"
            style="display:block;width:100%;padding:7px 14px;text-align:left;
                   background:none;border:none;cursor:pointer;
                   color:${m?"var(--fd-danger,#dc2626)":"var(--fd-text,#1e293b)"};
                   white-space:nowrap;font-size:13px"
        >${f} ${d}</button>`,p='<div style="border-top:1px solid var(--fd-border,#e2e8f0);margin:4px 0"></div>';if(a){const f=_getFileRows().filter(g=>_selectedPaths.has(g.dataset.path)),d=f.filter(g=>g.dataset.isDir==="1").length,u=f.length-d;let m;d===0?m=t("ctx_download_files",{n:u}):u===0?m=t("ctx_download_folders_zip",{n:d}):m=t("ctx_download_mixed",{nf:u,nd:d}),l.innerHTML=[r("⬇",m,"download-multi"),p,r("🗑",t("ctx_trash_multi",{n:s}),"trash-multi",!0)].join("")}else l.innerHTML=[c?r("📂",t("ctx_open"),"open"):r("👁",t("ctx_preview"),"preview"),c?r("⬇",t("ctx_download_zip"),"zip"):r("⬇",t("ctx_download"),"download"),r("🔗",t("ctx_share"),"share"),r("✂",t("ctx_move_rename"),"move"),r("ℹ",t("ctx_info"),"info"),p,r("🗑",t("ctx_trash"),"trash",!0)].join("");document.body.appendChild(l),l.classList.add("fd-ctx-menu-in"),setTimeout(()=>{document.addEventListener("click",_dismissContextMenu,{once:!0,capture:!0}),_ctxMenuScrollY=window.scrollY,document.addEventListener("scroll",_ctxMenuScroll,{passive:!0})},0),l.querySelectorAll(".fd-ctx-item").forEach(f=>{f.addEventListener("mouseenter",()=>f.style.background="var(--fd-surface3,#f1f5f9)"),f.addEventListener("mouseleave",()=>f.style.background="none"),f.addEventListener("click",()=>{_dismissContextMenu();const d=o.dataset.path,u=o.dataset.isDir==="1";switch(f.dataset.action){case"open":enterDir(d);break;case"preview":previewFile(d);break;case"download":downloadFile(d);break;case"zip":downloadFolderZip(d);break;case"share":openShareDialog(d,u);break;case"move":openMoveDialog(d);break;case"info":_showFileInfo(o);break;case"trash":deleteItem(d);break;case"download-multi":{_getFileRows().filter(m=>_selectedPaths.has(m.dataset.path)).forEach(m=>{m.dataset.isDir==="1"?downloadFolderZip(m.dataset.path):downloadFile(m.dataset.path)});break}case"trash-multi":{_trashSelectedPaths([..._selectedPaths]);break}}})}),requestAnimationFrame(()=>{const f=l.getBoundingClientRect();f.right>window.innerWidth&&(l.style.left=Math.max(4,window.innerWidth-f.width-8)+"px"),f.bottom>window.innerHeight&&(l.style.top=Math.max(4,n-f.height)+"px")})}let _fdInfoInspectorCleanup=()=>{};function _showFileInfo(e){_fdInfoInspectorCleanup(),document.getElementById("fd-info-panel")?.remove();const n=e.dataset.name||"—",o=e.dataset.path||"—",i=e.dataset.isDir==="1",c=e.dataset.mtime||"",s=e.dataset.uploader||"",a=parseInt(e.dataset.size,10),l=i?e.querySelector(".folder-size-cell")?.textContent?.trim()||"…":isNaN(a)?"—":formatBytes(a),r=!i&&n.includes(".")?n.split(".").pop().toUpperCase():null,p=i?"Folder":r?`${r} file`:"File",f=document.createElement("div");if(f.id="fd-info-panel",f.setAttribute("role","dialog"),f.setAttribute("aria-label",t("file_info_title")),f.style.cssText="position:fixed;right:12px;top:70px;width:280px;z-index:20000;background:var(--fd-surface,#fff);border:1px solid var(--fd-border,#e2e8f0);border-radius:12px;box-shadow:0 8px 30px rgba(0,0,0,0.14);padding:0;overflow:hidden;font-size:13px;animation:fd-info-in .18s ease",!document.getElementById("fd-info-kf")){const g=document.createElement("style");g.id="fd-info-kf",g.textContent="@keyframes fd-info-in{from{opacity:0;transform:translateY(-8px)}to{opacity:1;transform:none}}",document.head.appendChild(g)}const d=(g,b,x)=>`<div style="display:flex;justify-content:space-between;padding:5px 14px;
                     border-bottom:1px solid var(--fd-border,#e2e8f0)">
            <span style="color:var(--fd-muted,#64748b);flex-shrink:0;margin-right:8px;white-space:nowrap">${g}</span>
            <span style="color:var(--fd-text,#1e293b);text-align:right;word-break:break-all;font-family:${g==="CRC-32"?"monospace":"inherit"}">${x?b:escapeHtml(b)}</span>
         </div>`;f.innerHTML=`<div style="background:var(--fd-surface3,#f1f5f9);padding:10px 14px;
                     display:flex;justify-content:space-between;align-items:center;
                     border-bottom:1px solid var(--fd-border,#e2e8f0)">
            <span style="font-weight:600;color:var(--fd-text,#1e293b);font-size:14px">
                ℹ️ ${escapeHtml(t("file_info_title"))}
            </span>
            <button id="fd-info-close" style="background:none;border:none;cursor:pointer;
                font-size:18px;color:var(--fd-muted,#64748b);padding:0 2px;line-height:1">✕</button>
        </div>`+d(t("file_info_name"),n)+d(t("file_info_path"),o)+d(t("file_info_type"),p)+d(t("file_info_size"),l)+d(t("file_info_modified"),c?formatMtime(c):"—")+(s?d(t("file_info_uploaded_by"),s):"")+(i?"":`<div id="fd-info-cs-wrap">
            <div style="display:flex;justify-content:space-between;align-items:center;padding:5px 14px;border-bottom:1px solid var(--fd-border,#e2e8f0);gap:8px">
                <span style="color:var(--fd-muted,#64748b);flex-shrink:0;white-space:nowrap">CRC-32</span>
                <span id="fd-cs-val-crc32" style="display:flex;align-items:center;gap:4px;min-width:0"><span style="color:#94a3b8;font-size:12px">${escapeHtml(t("loading"))}</span></span>
            </div>
            <div style="display:flex;justify-content:space-between;align-items:center;padding:5px 14px;border-bottom:1px solid var(--fd-border,#e2e8f0);gap:8px">
                <span style="color:var(--fd-muted,#64748b);flex-shrink:0;white-space:nowrap">SHA-256</span>
                <span id="fd-cs-val-sha256" style="display:flex;align-items:center;gap:4px;min-width:0"><span style="color:#94a3b8;font-size:12px">${escapeHtml(t("loading"))}</span></span>
            </div>
        </div>`)+(i?"":`<div style="padding:8px 14px;border-bottom:1px solid var(--fd-border,#e2e8f0)">
            <button id="fd-info-dl" class="btn"
                style="width:100%;padding:5px;font-size:12px;text-align:center">
                ⬇ ${escapeHtml(t("download"))}
            </button></div>`),document.body.appendChild(f);let u=!1;try{u=localStorage.getItem("fd_pin_info_panel")==="1"}catch{}document.getElementById("fd-info-close").addEventListener("click",()=>{_fdInfoInspectorCleanup(),window.fdCloseFloatingPanel(f)});const m=document.getElementById("fd-info-dl");if(m&&m.addEventListener("click",()=>{_fdInfoInspectorCleanup(),f.remove(),downloadFile(o)}),i||_initChecksumSection(o,f),u){const g=b=>{if(f.contains(b.target)||b.target.closest&&b.target.closest(".fd-more-btn"))return;const x=b.target.closest&&b.target.closest(".fd-file-row");x&&(b.preventDefault(),b.stopPropagation(),_showFileInfo(x))};setTimeout(()=>document.addEventListener("click",g,!0),10),_fdInfoInspectorCleanup=()=>{document.removeEventListener("click",g,!0),_fdInfoInspectorCleanup=()=>{}}}else{const g=b=>{f.contains(b.target)||(window.fdCloseFloatingPanel(f),document.removeEventListener("click",g,!0))};setTimeout(()=>document.addEventListener("click",g,!0),10)}}function _initChecksumSection(e,n){let o=null;function i(r,p){const f=n.querySelector(`#fd-cs-val-${r}`);f&&(f.innerHTML='<span style="color:#d97706;font-size:12px"></span>',f.firstChild.textContent="⧗ "+t(p?"cs_calculating_upload":"cs_calculating"),p&&(f.firstChild.title=t("cs_calculating_upload_tip")))}function c(r,p){const f=n.querySelector(`#fd-cs-val-${r}`);if(!f)return;const d=r==="sha256"?p.slice(0,16)+"…":p;f.innerHTML=`<span style="font-family:monospace;font-size:11px;color:var(--fd-text,#1e293b);word-break:break-all;text-align:right" title="${escapeHtmlAttr(p)}">${escapeHtml(d)}</span><button id="fd-cs-copy-${r}" title="Copy ${r.toUpperCase()}" style="border:none;background:none;cursor:pointer;color:#94a3b8;font-size:13px;padding:0 0 0 3px;flex-shrink:0;line-height:1">⧉</button>`,n.querySelector(`#fd-cs-copy-${r}`)?.addEventListener("click",u=>{u.stopPropagation(),navigator.clipboard?.writeText(p);const m=n.querySelector(`#fd-cs-copy-${r}`);m&&(m.textContent="✓",setTimeout(()=>{m&&(m.textContent="⧉")},1500))})}function s(r,p,f){const d=n.querySelector(`#fd-cs-val-${r}`);if(!d)return;const u=f?` title="${escapeHtmlAttr(f)}"`:"",m=f?"⚠️ error":"—";d.innerHTML=`<span style="color:#94a3b8;font-size:12px"${u}>${m}</span><button id="fd-cs-calc-${r}" style="border:none;background:#f1f5f9;color:#3b82f6;cursor:pointer;padding:2px 7px;border-radius:6px;font-size:11px;font-weight:600;margin-left:4px;flex-shrink:0">${f?t("retry_btn"):t("cs_calc_btn")}</button>`,n.querySelector(`#fd-cs-calc-${r}`)?.addEventListener("click",async g=>{g.stopPropagation();for(const b of p)i(b);try{await apiCall("/api/v1/checksums/compute","POST",{path:e,algos:p},!0)}catch(b){s(r,p,b.message||"Request failed");return}a()})}function a(r=1800){n.isConnected&&(clearTimeout(o),o=setTimeout(l,r))}async function l(){if(!n.isConnected){clearTimeout(o);return}let r;try{r=await apiCall(`/api/v1/fileinfo${encodePath(e)}`,"GET",null,!0)}catch{const x='<span style="color:#94a3b8;font-size:12px">—</span>';["crc32","sha256"].forEach(w=>{const y=n.querySelector(`#fd-cs-val-${w}`);y&&(y.innerHTML=x)});return}if(!n.isConnected)return;if(r.integrity_issue&&!n.querySelector("#fd-info-integrity")){const x=document.createElement("div");x.id="fd-info-integrity",x.style.cssText="padding:8px 14px;background:#fef2f2;color:#b91c1c;font-size:12px;border-bottom:1px solid var(--fd-border,#e2e8f0)",x.textContent=t("info_integrity_warning",{date:formatMtime(String(r.integrity_issue.detected_at).replace(" ","T")+"Z")}),n.querySelector("#fd-info-cs-wrap")?.before(x)}const p=r.job,f=p&&(p.status==="pending"||p.status==="running"),d=p&&p.status==="error",u=d?p.error||"Computation failed":null,m=p&&p.algos||"",g=!!(p&&p.after_upload),b=[];r.crc32||b.push("crc32"),r.sha256||b.push("sha256"),r.crc32?c("crc32",r.crc32.toLowerCase()):f&&m.includes("crc32")?i("crc32",g):s("crc32",b.length?b:["crc32"],d&&m.includes("crc32")?u:null),r.sha256?c("sha256",r.sha256.toLowerCase()):f&&m.includes("sha256")?i("sha256",g):s("sha256",b.length?b:["sha256"],d&&m.includes("sha256")?u:null),f&&n.isConnected&&a(g?5e3:1800)}l()}async function loadFolderSize(e){const n=e.dataset.path;if(!(!n||!authToken))try{const o=`/api/v1/foldersize${encodePath(n)}`,i=await apiCall(o,"GET",null,!0);e.isConnected&&(e.textContent=formatBytes(i.size),e.title=`${i.file_count} file${i.file_count!==1?"s":""}`,e.style.color="")}catch{e.isConnected&&(e.textContent="—",e.style.color="#94a3b8")}}window.deleteItem=async function(e,n={}){const o=typeof n=="boolean"?{skipConfirm:n}:n||{},i=!!o.skipConfirm,c=!!o.silent,s=stripInternalPrefix(e);if(!i&&!await showConfirmModal({title:t("trash_single_title",{name:s}),message:t("sel_bar_delete_msg",{n:1,days:_lastKnownRetentionDays})+await _trashShareWarning([e])}))return!1;try{const l=(await apiCall("/api/v1/trash","POST",{path:e})).retention_days||30;return _lastKnownRetentionDays=l,_selectedPaths.delete(e),c||(_updateSelBar(),showToast(t("trash_single_toast",{name:s,days:l}))),loadDirectory(currentPath),l}catch(a){return showMessage(t("trash_delete_failed"),a.message),!1}};const _TRASH_BATCH_NOTICE_KEY="fd-trash-batch-notice-v1";function _showTrashBatchNotice(e,n){const o=n||30;localStorage.getItem(_TRASH_BATCH_NOTICE_KEY)||(localStorage.setItem(_TRASH_BATCH_NOTICE_KEY,"1"),showMessage(t("trash_moved_toast",{n:e}),t("trash_batch_notice_body",{days:o})))}(function(){if(document.getElementById("_fd-spin-style"))return;const e=document.createElement("style");e.id="_fd-spin-style",e.textContent="@keyframes spin{from{transform:rotate(0deg)}to{transform:rotate(360deg)}}",document.head.appendChild(e)})();async function openTrashView(){document.getElementById("trash-overlay")?.remove();const e=document.createElement("div");e.id="trash-overlay",e.className="modal-overlay",e.innerHTML=`
        <div class="modal-content" style="max-width:680px;width:95vw;padding:0;overflow:hidden;border-radius:14px">
            <div style="background:linear-gradient(135deg,#dc2626,#b91c1c);padding:16px 20px;
                        display:flex;align-items:center;justify-content:space-between">
                <div>
                    <div id="trash-title" style="color:white;font-weight:700;font-size:16px">🗑 Trash</div>
                    <div id="trash-subtitle" style="color:rgba(255,255,255,.75);font-size:12px;margin-top:2px"></div>
                </div>
                <div onclick="window.fdCloseOverlay(document.getElementById('trash-overlay'))"
                    style="background:rgba(255,255,255,.15);border:none;color:white;
                           border-radius:6px;padding:4px 10px;cursor:pointer;font-size:14px
                           ;display:inline-block">${t("close")||"✕"}</div>
            </div>
            <div id="trash-notice" style="display:none;padding:8px 20px;background:#fef3c7;
                border-bottom:1px solid #fde68a;font-size:12px;color:#92400e"></div>
            <div style="padding:12px 20px;border-bottom:1px solid #e2e8f0;display:flex;
                        justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap">
                <span style="font-size:12px;color:#64748b">
                    ${t("trash_retention_notice")!=="trash_retention_notice"?t("trash_retention_notice"):"Files are automatically deleted after their retention period. Trash does not count toward your storage quota."}
                </span>
                <button id="trash-empty-btn"
                    style="background:#dc2626;color:white;border:none;border-radius:7px;
                           padding:6px 14px;cursor:pointer;font-size:12px;font-weight:600;
                           white-space:nowrap">
                    ${t("trash_empty_btn")!=="trash_empty_btn"?t("trash_empty_btn"):"Empty Trash"}
                </button>
            </div>
            <div id="trash-body" style="max-height:55vh;overflow-y:auto;padding:8px 0">
                ${_loadingHtml()}
            </div>
        </div>`,document.body.appendChild(e),e.addEventListener("click",n=>{n.target===e&&window.fdCloseOverlay(e)}),await _refreshTrashView(),document.getElementById("trash-empty-btn").addEventListener("click",async()=>{if(await showConfirmModal({title:"Empty Trash?",message:"Everything in the Trash will be permanently deleted. This cannot be undone."}))try{await apiCall("/api/v1/trash","DELETE"),await _refreshTrashView()}catch(o){alert("Failed to empty trash: "+o.message)}})}async function _refreshTrashView({quiet:e=!1}={}){const n=document.getElementById("trash-body"),o=document.getElementById("trash-subtitle"),i=document.getElementById("trash-notice");if(!n)return;const c=n.scrollTop;e||(n.innerHTML=_loadingHtml());let s;try{s=await apiCall("/api/v1/trash","GET")}catch(f){n.innerHTML=`<div style="padding:24px;text-align:center;color:#ef4444">Failed: ${escapeHtml(f.message)}</div>`;return}const a=s.items||[];if(s.retention_days&&(_lastKnownRetentionDays=s.retention_days),o.textContent=a.length===1?t("trash_1_item")!=="trash_1_item"?t("trash_1_item"):"1 item":t("trash_n_items")!=="trash_n_items"?t("trash_n_items",{n:a.length}):`${a.length} items`,s.retention_days===7&&i?(i.textContent="⚠ "+t("trash_retention_reduced_notice",{days:s.retention_days}),i.style.display="block"):i&&(i.style.display="none"),!a.length){n.innerHTML='<div style="padding:40px;text-align:center;color:#94a3b8;font-size:15px">🗑 Trash is empty</div>';return}function l(f){return f?new Date(f*1e3).toLocaleString():"—"}function r(f){return f<1024?f+" B":f<1048576?(f/1024).toFixed(1)+" KB":f<1073741824?(f/1048576).toFixed(1)+" MB":(f/1073741824).toFixed(2)+" GB"}function p(f){const d=Math.ceil((f-Date.now()/1e3)/86400);return d<=0?`<span style="color:#ef4444">${t("trash_days_expiring")!=="trash_days_expiring"?t("trash_days_expiring"):"Expiring soon"}</span>`:d===1?`<span style="color:#f59e0b">${t("trash_days_1")!=="trash_days_1"?t("trash_days_1"):"1 day left"}</span>`:d<=3?`<span style="color:#f59e0b">${t("trash_days_n")!=="trash_days_n"?t("trash_days_n",{n:d}):`${d} days left`}</span>`:`<span style="color:#64748b">${t("trash_days_n")!=="trash_days_n"?t("trash_days_n",{n:d}):`${d} days left`}</span>`}n.innerHTML=a.map(f=>`
        <div class="trash-row" data-id="${f.id}"
             style="display:flex;align-items:center;gap:10px;padding:10px 20px;
                    border-bottom:1px solid #f1f5f9;transition:background .12s"
             onmouseenter="this.style.background='#f8fafc'"
             onmouseleave="this.style.background=''">
            <span style="font-size:18px;flex-shrink:0">${f.is_dir?"📁":"📄"}</span>
            <div style="flex:1;min-width:0">
                <div style="font-weight:500;font-size:13px;overflow:hidden;text-overflow:ellipsis;
                            white-space:nowrap" title="${escapeHtmlAttr(f.original_path)}">
                    ${escapeHtml(f.name)}
                </div>
                <div style="font-size:11px;color:#94a3b8;margin-top:2px">
                    ${escapeHtml(f.original_path)} &nbsp;·&nbsp;
                    ${r(f.size_bytes)} &nbsp;·&nbsp;
                    ${t("trash_deleted_label")} ${l(f.deleted_at)}
                </div>
            </div>
            <div style="flex-shrink:0;font-size:11px;text-align:right;min-width:70px">
                ${p(f.expires_at)}
            </div>
            <div style="display:flex;gap:6px;flex-shrink:0">
                ${f.is_dir?`<button class="trash-browse-btn" data-trash-path="${escapeHtmlAttr(f.trash_path)}" data-id="${f.id}"
                           style="background:#4f46e5;color:white;border:none;border-radius:6px;
                                  padding:4px 10px;cursor:pointer;font-size:12px">
                           ${t("trash_browse")}
                       </button>`:`<button class="trash-preview-btn" data-id="${f.id}" data-name="${escapeHtmlAttr(f.name)}"
                           style="background:#4f46e5;color:white;border:none;border-radius:6px;
                                  padding:4px 10px;cursor:pointer;font-size:12px">
                           ${t("trash_preview")}
                       </button>`}
                <button class="trash-restore-btn" data-id="${f.id}"
                    style="background:#15803d;color:white;border:none;border-radius:6px;
                           padding:4px 10px;cursor:pointer;font-size:12px;font-weight:600">
                    ${t("trash_restore")}
                </button>
                <button class="trash-del-btn" data-id="${f.id}" data-name="${escapeHtmlAttr(f.name)}"
                    style="background:#dc2626;color:white;border:none;border-radius:6px;
                           padding:4px 10px;cursor:pointer;font-size:12px">
                    ${t("trash_delete")}
                </button>
            </div>
        </div>`).join(""),n.scrollTop=c,n.querySelectorAll(".trash-restore-btn").forEach(f=>{f.addEventListener("click",async()=>{const d=+f.dataset.id,u=f.closest(".trash-row");u?.querySelectorAll("button").forEach(b=>{b.disabled=!0}),u&&(u.style.opacity=".5");const m=()=>{u?.querySelectorAll("button").forEach(b=>{b.disabled=!1}),u&&(u.style.opacity="")},g=async b=>{await apiCall(`/api/v1/trash/${d}/restore`,"POST",b),loadDirectory(currentPath),await _refreshTrashView({quiet:!0})};try{await g(null)}catch(b){if(b.code==="exists"&&b.data?.suggested){const x=await showPromptModal({title:t("trash_restore_exists_title"),label:t("trash_restore_exists_msg",{path:b.data.path}),defaultValue:b.data.suggested,confirmLabel:t("trash_restore")});if(x&&x.trim())try{await g({new_name:x.trim()});return}catch(w){w.message!=="SESSION_EXPIRED"&&showMessage(t("trash_restore"),w.code==="exists"?t("trash_restore_exists_msg",{path:w.data?.path||x}):w.message)}}else b.message!=="SESSION_EXPIRED"&&showMessage(t("trash_restore"),b.message);m()}})}),n.querySelectorAll(".trash-del-btn").forEach(f=>{f.addEventListener("click",async()=>{const d=+f.dataset.id,u=f.dataset.name||"";if(await showConfirmModal({title:t("trash_perm_delete_title",{name:u}),message:t("trash_perm_delete_body")}))try{await apiCall(`/api/v1/trash/${d}`,"DELETE"),await _refreshTrashView({quiet:!0})}catch(g){showToast(t("trash_delete_failed")+": "+g.message,{type:"error"})}})}),n.querySelectorAll(".trash-preview-btn").forEach(f=>{f.addEventListener("click",()=>{_previewTrashFile(+f.dataset.id,f.dataset.name)})})}window.promptRename=function(e){openMoveDialog(e)};async function openMoveDialog(e){const n=e.split("/").pop()||e,o=e.includes("/")&&e.slice(0,e.lastIndexOf("/"))||"/";if(!document.getElementById("fd-move-style")){const h=document.createElement("style");h.id="fd-move-style",h.textContent=`
            .mv-tree-row{display:flex;align-items:center;gap:0;cursor:pointer;border-radius:6px;
                padding:3px 6px;font-size:13px;user-select:none;white-space:nowrap}
            .mv-tree-row:hover{background:#f1f5f9}
            .mv-tree-row.mv-selected{background:#dbeafe;font-weight:600}
            .mv-tree-row.mv-selected:hover{background:#bfdbfe}
            .mv-expand-btn{background:none;border:none;cursor:pointer;padding:0 2px;
                font-size:11px;width:18px;text-align:center;color:#64748b;flex-shrink:0}
            .mv-expand-btn:hover{color:#1e293b}
            .mv-tree-label{overflow:hidden;text-overflow:ellipsis}
            #mv-name-input{width:100%;padding:7px 10px;border:1px solid #e2e8f0;border-radius:8px;
                font-size:14px;font-family:Inter,sans-serif;outline:none;box-sizing:border-box}
            #mv-name-input:focus{border-color:#3b82f6;box-shadow:0 0 0 2px rgba(59,130,246,.15)}
            .mv-tab{padding:6px 14px;border:none;border-radius:6px;font-size:13px;font-weight:600;
                cursor:pointer;background:none;color:#64748b;transition:background .15s,color .15s}
            .mv-tab.mv-active{background:#2563eb;color:#fff}
            .mv-tab:not(.mv-active):hover{background:#f1f5f9;color:#1e293b}
            [data-theme="dark"] .mv-tab{color:#94a3b8}
            [data-theme="dark"] .mv-tab:not(.mv-active):hover{background:#2d3f52;color:#e2e8f0}
            [data-theme="dark"] .mv-tab.mv-active{color:#fff}
            [data-theme="dark"] .mv-tree-row:hover{background:#2d3f52}
            [data-theme="dark"] .mv-tree-row.mv-selected{background:#1e3a5f}
            [data-theme="dark"] .mv-tree-row.mv-selected:hover{background:#25476f}
        `,document.head.appendChild(h)}const i=document.createElement("div");i.className="modal-overlay",i.id="mv-dialog-overlay",i.innerHTML=`
        <div class="modal-content" style="max-width:560px;width:95vw;padding:0;overflow:hidden;border-radius:14px">
            <!-- Header -->
            <div style="background:linear-gradient(135deg,#3b82f6,#6366f1);padding:16px 20px;display:flex;align-items:center;justify-content:space-between">
                <div>
                    <div id="mv-dialog-title" style="color:white;font-weight:700;font-size:16px">📁 ${escapeHtml(t("move_rename_copy"))}</div>
                    <div style="color:rgba(255,255,255,.75);font-size:12px;margin-top:2px;max-width:380px;
                        overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${escapeHtmlAttr(e)}">${escapeHtml(e)}</div>
                </div>
                <button id="mv-close" style="background:rgba(255,255,255,.2);border:none;border-radius:50%;
                    width:30px;height:30px;color:white;font-size:16px;cursor:pointer;display:flex;align-items:center;justify-content:center">✕</button>
            </div>

            <!-- Tabs -->
            <div style="display:flex;gap:6px;padding:14px 20px 0">
                <button class="mv-tab mv-active" data-tab="move">✂️ ${escapeHtml(t("move"))}</button>
                <button class="mv-tab" data-tab="rename">✏️ ${escapeHtml(t("rename"))}</button>
                <button class="mv-tab" data-tab="copy">📋 ${escapeHtml(t("copy"))}</button>
            </div>

            <!-- Move/Copy tab body -->
            <div id="mv-tab-move" style="padding:14px 20px 20px">
                <div style="font-size:13px;color:#64748b;margin-bottom:8px">
                    ${escapeHtml(t("mv_select_dest"))}
                </div>
                <!-- New folder shortcut -->
                <div style="display:flex;gap:6px;margin-bottom:8px">
                    <input id="mv-new-folder-input" placeholder="${escapeHtmlAttr(t("mv_new_subfolder_ph"))}" style="flex:1;padding:5px 9px;border:1px solid #e2e8f0;border-radius:7px;font-size:13px;font-family:Inter,sans-serif;outline:none">
                    <button id="mv-new-folder-btn" style="background:#0369a1;color:white;border:none;border-radius:7px;padding:5px 12px;font-size:13px;font-weight:600;cursor:pointer;white-space:nowrap">${escapeHtml(t("mv_new_folder_btn"))}</button>
                </div>
                <!-- Tree -->
                <div id="mv-tree" style="border:1px solid #e2e8f0;border-radius:8px;background:#f8fafc;
                    height:240px;overflow-y:auto;padding:6px 4px"></div>
                <!-- Selected path display -->
                <div style="margin-top:8px;font-size:12px;color:#64748b">
                    ${escapeHtml(t("destination"))} <span id="mv-dest-label" style="font-weight:600;color:#1e293b">/</span>
                </div>
            </div>

            <!-- Rename tab body -->
            <div id="mv-tab-rename" style="display:none;padding:14px 20px 20px">
                <label style="display:block;font-size:13px;color:#64748b;margin-bottom:6px">${escapeHtml(t("mv_new_name_label"))}</label>
                <input id="mv-name-input" type="text" value="${escapeHtmlAttr(n)}" spellcheck="false" autocomplete="off">
                <div style="font-size:12px;color:#94a3b8;margin-top:6px">${escapeHtml(t("mv_rename_hint"))}</div>
            </div>

            <!-- Footer -->
            <div style="padding:12px 20px 18px;display:flex;gap:8px;justify-content:flex-end;border-top:1px solid #f1f5f9">
                <button id="mv-cancel-btn" class="btn" style="background:#e2e8f0;color:#1e293b">${escapeHtml(t("cancel"))}</button>
                <button id="mv-confirm-btn" class="btn" style="background:#2563eb;min-width:110px">${escapeHtml(t("mv_move_here"))}</button>
            </div>
        </div>`,document.body.appendChild(i);let c="move",s=o;const a=new Map,l=h=>i.querySelector("#"+h),r=i.querySelector(".modal-content");function p(h){if(!r){h();return}const v=r.getBoundingClientRect().height;h();const _=r.getBoundingClientRect().height;if(Math.abs(v-_)<2)return;const $=r.style.overflow;r.style.overflow="hidden",r.style.height=v+"px",r.offsetHeight,r.style.transition="height .22s cubic-bezier(.4,0,.2,1)",r.style.height=_+"px";const S=T=>{T&&T.type==="transitionend"&&T.propertyName!=="height"||(r.style.transition="",r.style.height="",r.style.overflow=$,r.removeEventListener("transitionend",S))};r.addEventListener("transitionend",S),setTimeout(S,300)}function f(h){c=h,i.querySelectorAll(".mv-tab").forEach(_=>{_.classList.toggle("mv-active",_.dataset.tab===h)}),p(()=>{l("mv-tab-move").style.display=h==="move"||h==="copy"?"":"none",l("mv-tab-rename").style.display=h==="rename"?"":"none"});const v=l("mv-confirm-btn");h==="move"&&(v.textContent=t("mv_move_here"),v.style.background="#3b82f6"),h==="copy"&&(v.textContent=t("mv_copy_here"),v.style.background="#0369a1"),h==="rename"&&(v.textContent=t("mv_rename_btn"),v.style.background="#8b5cf6")}function d(){l("mv-dest-label").textContent=s||"/"}function u(h){return a.has(h)||a.set(h,{children:[],loaded:!1,expanded:!1,loading:!1}),a.get(h)}async function m(h){const v=u(h);if(!(v.loaded||v.loading)){v.loading=!0;try{const _=h==="/"?"/api/v1/list/":`/api/v1/list${encodePath(h)}`,$=await apiCall(_,"GET",null,!0);v.children=($.entries||[]).filter(S=>S.is_dir).map(S=>S.path).sort((S,T)=>S.localeCompare(T,void 0,{sensitivity:"base"})),v.loaded=!0}catch{v.children=[],v.loaded=!0}v.loading=!1}}function g(h,v){return h.map(_=>{const $=u(_),S=_.split("/").pop()||_,T=_===s,M=$.loaded?$.children.length>0:!0,P=$.loading?"⟳":!M&&$.loaded?"·":$.expanded?"▾":"▸";return`<div class="mv-tree-row${T?" mv-selected":""}"
                        data-path="${escapeHtmlAttr(_)}"
                        style="padding-left:${8+v*16}px">
                    <button class="mv-expand-btn" data-expand="${escapeHtmlAttr(_)}">${P}</button>
                    <span class="mv-tree-label" title="${escapeHtmlAttr(_)}">📁 ${escapeHtml(S)}</span>
                </div>
                ${$.expanded&&$.children.length>0?g($.children,v+1):""}`}).join("")}async function b(){const h=l("mv-tree");if(!h)return;const v=u("/");v.loaded||(h.innerHTML=_loadingHtml("12px"),await m("/"),v.expanded=!0),h.innerHTML=`
            <div class="mv-tree-row${s==="/"?" mv-selected":""}" data-path="/"
                style="padding-left:8px;font-weight:600">
                <button class="mv-expand-btn" data-expand="/">▾</button>
                <span class="mv-tree-label">🏠 / (root)</span>
            </div>
            ${g(v.children,1)}`,x()}function x(){const h=l("mv-tree");h&&(h.querySelectorAll(".mv-tree-row").forEach(v=>{v.addEventListener("click",_=>{_.target.classList.contains("mv-expand-btn")||(s=v.dataset.path,d(),b())})}),h.querySelectorAll(".mv-expand-btn").forEach(v=>{v.addEventListener("click",async _=>{_.stopPropagation();const $=v.dataset.expand,S=u($);S.loaded?S.expanded=!S.expanded:(await m($),S.expanded=!0),b()})}))}l("mv-new-folder-btn").addEventListener("click",async()=>{const h=l("mv-new-folder-input"),v=h.value.trim();if(!v)return;const _=(s.endsWith("/")?s:s+"/")+v;try{await apiCall("/api/v1/mkdir","POST",{path:_},!0),h.value="";const $=u(s);$.loaded=!1,$.expanded=!0,await m(s),s=_,d(),b()}catch($){showMessage(t("create_folder_failed"),$.message)}}),l("mv-new-folder-input").addEventListener("keydown",h=>{h.key==="Enter"&&l("mv-new-folder-btn").click()}),i.querySelectorAll(".mv-tab").forEach(h=>{h.addEventListener("click",()=>f(h.dataset.tab))}),l("mv-confirm-btn").addEventListener("click",async()=>{const h=l("mv-confirm-btn");if(!i.isConnected)return;if(c==="rename"){const _=l("mv-name-input").value.trim();if(!_||_.includes("/")){showMessage(t("mv_invalid_name_title"),t("mv_invalid_name_body"));return}const $=o==="/"?"/"+_:o+"/"+_;h.disabled=!0,h.textContent=t("mv_renaming");const S=showSpinnerOverlay(t("mv_renaming"),{minMs:1e3});try{await withMinDelay(apiCall("/api/v1/rename","POST",{old:e,new:$}),1e3),S(),i.remove(),_dropSelectedUnder(e),_updateSelBar(),loadDirectory(currentPath)}catch(T){S(),h.disabled=!1,h.textContent=t("mv_rename_btn"),T.message!=="SESSION_EXPIRED"&&showMessage(t("mv_rename_failed_title"),T.message)}return}if(!s){showMessage(t("mv_no_destination_title"),t("mv_no_destination_body"));return}const v=(s.endsWith("/")?s:s+"/")+n;if(c==="move"){if(v===e){showMessage(t("mv_same_location_title"),t("mv_same_location_body"));return}h.disabled=!0,h.textContent=t("mv_moving");const _=showSpinnerOverlay(t("mv_moving"),{minMs:1e3});try{await withMinDelay(apiCall("/api/v1/rename","POST",{old:e,new:v}),1e3),_(),i.remove(),_dropSelectedUnder(e),_updateSelBar(),loadDirectory(currentPath)}catch($){_(),h.disabled=!1,h.textContent=t("mv_move_here"),$.message!=="SESSION_EXPIRED"&&showMessage(t("mv_move_failed_title"),$.message)}}else{if(v===e){showMessage(t("mv_same_location_title"),t("mv_same_location_body"));return}h.disabled=!0,h.textContent=t("mv_copying");try{const _=await apiCall("/api/v1/copy","POST",{src:e,dest:v});i.remove();const $=e.split("/").filter(Boolean).pop()||e;_startCopyJobTracking(_.job_id,$)}catch(_){h.disabled=!1,h.textContent=t("mv_copy_here"),_.message!=="SESSION_EXPIRED"&&showMessage(t("mv_copy_failed_title"),_.message)}}});const w=()=>{window.fdCloseOverlay(i),_detachModalKeys()};l("mv-cancel-btn").addEventListener("click",w),l("mv-close").addEventListener("click",w);function y(){_attachModalKeys(()=>{i.isConnected&&l("mv-confirm-btn").click()},w)}i.querySelectorAll(".mv-tab").forEach(h=>{h.addEventListener("click",()=>y())}),y(),l("mv-name-input").addEventListener("keydown",h=>{h.key==="Enter"&&(h.preventDefault(),h.stopPropagation(),l("mv-confirm-btn").click())}),i.addEventListener("click",h=>{h.target===i&&w()}),d();async function k(h){const v=h.split("/").filter(Boolean);let _="/";u("/").expanded=!0,await m("/");for(const $ of v){_=_==="/"?"/"+$:_+"/"+$;const S=u(_);S.expanded=!0,await m(_)}}k(o).then(()=>b())}async function promptCreateFolder(){const e=await showPromptModal({title:t("create_folder_title"),label:t("folder_name_label"),defaultValue:"NewFolder",confirmLabel:t("create")});if(e)try{let n=currentPath.endsWith("/")?currentPath+e:currentPath+"/"+e;await apiCall("/api/v1/mkdir","POST",{path:n},!0),showToast(t("folder_created_toast",{name:e})),loadDirectory(currentPath)}catch(n){try{const o=new FormData;o.append("fileToUpload",new Blob([""]),".placeholder");let i=currentPath.endsWith("/")?currentPath+e:currentPath+"/"+e;const c="/api/v1/upload/"+encodePath(i);await uploadFormData(c,o),showToast(t("folder_created_toast",{name:e})),loadDirectory(currentPath)}catch(o){showMessage(t("create_folder_failed"),n.message||String(o))}}}const ANON_TOKEN_KEY_PREFIX="fluxdrop_anon_upload_";function saveAnonDeviceToken(e,n){try{localStorage.setItem(ANON_TOKEN_KEY_PREFIX+e,n)}catch{}}function loadAnonDeviceToken(e){try{return localStorage.getItem(ANON_TOKEN_KEY_PREFIX+e)||null}catch{return null}}function removeAnonDeviceToken(e){try{localStorage.removeItem(ANON_TOKEN_KEY_PREFIX+e)}catch{}}const INTERRUPTED_KEY_PREFIX="fluxdrop_interrupted_";function saveInterruptedUpload(e,n){try{localStorage.setItem(INTERRUPTED_KEY_PREFIX+e,JSON.stringify(n))}catch{}}function loadInterruptedUpload(e){try{const n=localStorage.getItem(INTERRUPTED_KEY_PREFIX+e);return n?JSON.parse(n):null}catch{return null}}function removeInterruptedUpload(e){try{localStorage.removeItem(INTERRUPTED_KEY_PREFIX+e)}catch{}}function getAllInterruptedUploads(){const e=[];try{for(let n=0;n<localStorage.length;n++){const o=localStorage.key(n);if(o&&o.startsWith(INTERRUPTED_KEY_PREFIX))try{e.push(JSON.parse(localStorage.getItem(o)))}catch{}}}catch{}return e}function _concurrencyForSpeed(e){if(!e||e<=0)return 3;const n=e/1024;return n<100?1:n<500?2:n<2e3?3:n<5e3?4:6}function _Sha256(){const e=_Sha256.K||(_Sha256.K=new Uint32Array([1116352408,1899447441,3049323471,3921009573,961987163,1508970993,2453635748,2870763221,3624381080,310598401,607225278,1426881987,1925078388,2162078206,2614888103,3248222580,3835390401,4022224774,264347078,604807628,770255983,1249150122,1555081692,1996064986,2554220882,2821834349,2952996808,3210313671,3336571891,3584528711,113926993,338241895,666307205,773529912,1294757372,1396182291,1695183700,1986661051,2177026350,2456956037,2730485921,2820302411,3259730800,3345764771,3516065817,3600352804,4094571909,275423344,430227734,506948616,659060556,883997877,958139571,1322822218,1537002063,1747873779,1955562222,2024104815,2227730452,2361852424,2428436474,2756734187,3204031479,3329325298])),n=new Uint32Array([1779033703,3144134277,1013904242,2773480762,1359893119,2600822924,528734635,1541459225]),o=new Uint32Array(64),i=new Uint8Array(64);let c=0,s=0;function a(l,r){for(let w=0;w<16;w++,r+=4)o[w]=l[r]<<24|l[r+1]<<16|l[r+2]<<8|l[r+3];for(let w=16;w<64;w++){const y=o[w-15],k=o[w-2];o[w]=((y>>>7|y<<25)^(y>>>18|y<<14)^y>>>3)+((k>>>17|k<<15)^(k>>>19|k<<13)^k>>>10)+o[w-7]+o[w-16]}let p=n[0],f=n[1],d=n[2],u=n[3],m=n[4],g=n[5],b=n[6],x=n[7];for(let w=0;w<64;w++){const y=x+((m>>>6|m<<26)^(m>>>11|m<<21)^(m>>>25|m<<7))+(m&g^~m&b)+e[w]+o[w]|0,k=((p>>>2|p<<30)^(p>>>13|p<<19)^(p>>>22|p<<10))+(p&f^p&d^f&d)|0;x=b,b=g,g=m,m=u+y|0,u=d,d=f,f=p,p=y+k|0}n[0]+=p,n[1]+=f,n[2]+=d,n[3]+=u,n[4]+=m,n[5]+=g,n[6]+=b,n[7]+=x}return{update(l){let r=0;if(s+=l.length,c){for(;c<64&&r<l.length;)i[c++]=l[r++];if(c<64)return;a(i,0),c=0}for(;r+64<=l.length;r+=64)a(l,r);for(;r<l.length;)i[c++]=l[r++]},hex(){const l=s*8,r=new Uint8Array((c<56?56:120)-c+8);r[0]=128;const p=Math.floor(l/4294967296),f=l>>>0,d=r.length;return r[d-8]=p>>>24,r[d-7]=p>>>16,r[d-6]=p>>>8,r[d-5]=p,r[d-4]=f>>>24,r[d-3]=f>>>16,r[d-2]=f>>>8,r[d-1]=f,this.update(r),Array.from(n,u=>u.toString(16).padStart(8,"0")).join("")}}}const _CONFLICT_PREF_KEY="fluxdrop_upload_conflict";let _conflictBatchChoice=null;function _uploadConflictPref(){const e=localStorage.getItem(_CONFLICT_PREF_KEY);return e==="rename"||e==="replace"?e:"ask"}async function _sha256OfFile(e,n,o){const i=_Sha256(),c=4*1024*1024;for(let s=0;s<e.size;s+=c){if(o&&o())return null;i.update(new Uint8Array(await e.slice(s,s+c).arrayBuffer())),n&&n(Math.min(s+c,e.size)/e.size)}return i.hex()}async function _serverSha256(e,n){let o=!1;for(let i=0;i<400;i++){if(n&&n())return null;const c=await apiCall(`/api/v1/fileinfo${encodePath(e)}`,"GET",null,!0);if(c.sha256)return c.sha256.toLowerCase();const s=c.job;if(s&&s.status==="error")throw new Error(s.error||"checksum failed");!o&&!(s&&(s.status==="pending"||s.status==="running"))&&(await apiCall("/api/v1/checksums/compute","POST",{path:e,algos:["sha256"]},!0),o=!0),await new Promise(a=>setTimeout(a,1500))}throw new Error("timed out")}function _askUploadConflict(e,n,o){return new Promise(i=>{const c=o.existing||{},s=(window._uploadQueue||[]).length;let a=!1;const l=document.createElement("div");l.className="modal-overlay",l.id="fd-conflict-overlay";const r="padding:6px 10px;border-bottom:1px solid var(--fd-border,#e2e8f0)",p=c.size===e.size;l.innerHTML=`
            <div class="modal-content" style="max-width:520px;width:95vw">
                <h3 style="margin:0 0 6px;font-size:17px">${escapeHtml(t("conflict_title"))}</h3>
                <p style="margin:0 0 12px;font-size:13px;color:#64748b">${escapeHtml(t("conflict_body",{name:c.name||e.name}))}</p>
                <table style="width:100%;border-collapse:collapse;font-size:13px;margin-bottom:10px">
                    <tr><td style="${r}"></td>
                        <th style="${r};text-align:left">${escapeHtml(t("conflict_existing"))}</th>
                        <th style="${r};text-align:left">${escapeHtml(t("conflict_new"))}</th></tr>
                    <tr><td style="${r};color:#64748b">${escapeHtml(t("file_info_size"))}</td>
                        <td style="${r}">${formatBytes(c.size||0)}</td>
                        <td style="${r}${p?"":";font-weight:600"}">${formatBytes(e.size)}</td></tr>
                    <tr><td style="${r};color:#64748b">${escapeHtml(t("file_info_modified"))}</td>
                        <td style="${r}">${escapeHtml(formatMtime(c.mtime?c.mtime*1e3:0))}</td>
                        <td style="${r}">${escapeHtml(formatMtime(e.lastModified))}</td></tr>
                </table>
                <div style="display:flex;align-items:center;gap:8px;margin-bottom:12px;font-size:13px">
                    <button id="fd-cf-compare" class="btn" style="background:#e2e8f0;color:#1e293b;padding:4px 10px;font-size:12px">${escapeHtml(t("conflict_compare"))}</button>
                    <span id="fd-cf-result" style="color:#64748b"></span>
                </div>
                ${s?`<label style="display:flex;gap:6px;align-items:center;font-size:13px;margin-bottom:12px">
                    <input type="checkbox" id="fd-cf-all"> ${escapeHtml(t("conflict_apply_all",{n:s}))}</label>`:""}
                <div style="display:flex;flex-wrap:wrap;gap:8px;justify-content:flex-end">
                    <button id="fd-cf-skip" class="btn" style="background:#e2e8f0;color:#1e293b">${escapeHtml(t("conflict_skip"))}</button>
                    <button id="fd-cf-rename" class="btn" style="background:#0369a1"
                        title="${escapeHtmlAttr(o.suggested_name||"")}">${escapeHtml(t("conflict_keep_both"))}</button>
                    <button id="fd-cf-replace" class="btn" style="background:#b45309"
                        title="${escapeHtmlAttr(t("conflict_replace_hint"))}">${escapeHtml(t("conflict_replace"))}</button>
                </div>
            </div>`,document.body.appendChild(l);const f=u=>{a=!0,_detachModalKeys();const m=!!l.querySelector("#fd-cf-all")?.checked;window.fdCloseOverlay?window.fdCloseOverlay(l):l.remove(),i({choice:u,all:m})};l.querySelector("#fd-cf-skip").addEventListener("click",()=>f("skip")),l.querySelector("#fd-cf-rename").addEventListener("click",()=>f("rename")),l.querySelector("#fd-cf-replace").addEventListener("click",()=>f("replace")),_attachModalKeys(()=>f("rename"),()=>f("skip"));const d=l.querySelector("#fd-cf-result");l.querySelector("#fd-cf-compare").addEventListener("click",async u=>{if(u.currentTarget.disabled=!0,!p){d.textContent=t("conflict_differ_size");return}try{d.textContent=t("conflict_hashing",{pct:0});const[m,g]=await Promise.all([_sha256OfFile(e,b=>{a||(d.textContent=t("conflict_hashing",{pct:Math.floor(b*100)}))},()=>a),_serverSha256(n,()=>a)]);if(a||!m||!g)return;d.textContent=m===g?t("conflict_identical"):t("conflict_differ"),d.style.color=m===g?"#16a34a":"#dc2626"}catch(m){a||(d.textContent=t("conflict_compare_failed",{error:m.message||String(m)}))}})})}let _lastUploadSpeed=null;async function uploadChunked(e,n,o={}){const i=o.ownerType||"user",c=o.shareToken||"";function s(E){const L={};return authToken&&(L.Authorization=`Bearer ${authToken}`),E&&(L["X-Anon-Device-Token"]=E),L}let a,l,r,p,f,d=null,u=null;if(o.resumeToken)a=o.resumeToken,l=o.resumeAnonToken||loadAnonDeviceToken(a)||null,r=o.resumeChunkSize||1*1024*1024,p=e.size===0?0:Math.ceil(e.size/r)||1,f=o.resumeFromChunk||0;else{const z=e.size<26214400,C=_lastUploadSpeed&&Date.now()-_lastUploadSpeed.at<10*6e4?_lastUploadSpeed.bps:null,[B,R]=await Promise.allSettled([fetchWithFallback(`${API_BASE_URL}/api/v1/upload_session/config`,{headers:s(null)}).then(j=>j.ok?j.json():null).catch(()=>null),(async()=>{if(z)return C;const j=new Uint8Array(524288),Y=performance.now(),ie=await fetchWithFallback(`${API_BASE_URL}/api/v1/upload_session/speed_probe`,{method:"POST",headers:{"Content-Type":"application/octet-stream","Content-Length":String(524288),...s(null)},body:j}),ge=(performance.now()-Y)/1e3;return ie.ok&&ge>0?524288/ge:null})()]),I=B.status==="fulfilled"?B.value:null,q=R.status==="fulfilled"?R.value:null;let F=I&&I.chunk_size?I.chunk_size:1*1024*1024;const oe=20,A=32*1024,D=I&&I.max_chunk_size?I.max_chunk_size:F,ke=_concurrencyForSpeed(q),fe=q?q/ke:null;let G=null;fe&&(G=Math.round(Math.max(A,Math.min(fe*oe,D)))),!G&&z&&(G=Math.min(1*1024*1024,D));const $e=G||F,Ee=e.size===0?0:Math.ceil(e.size/$e)||1,ue={filename:e.name,dest_path:n,total_size:e.size,total_chunks:Ee,preferred_chunk_size:G,sha256:null,owner_type:i,share_token:c,on_conflict:_conflictBatchChoice==="skip"?"ask":_conflictBatchChoice||_uploadConflictPref()},me=()=>fetchWithFallback(`${API_BASE_URL}/api/v1/upload_session/init`,{method:"POST",headers:{"Content-Type":"application/json",...s(null)},body:JSON.stringify(ue)});let N=await me();if(N.ok){const j=await N.clone().json().catch(()=>({}));if(j.conflict){const{choice:Y,all:ie}=_conflictBatchChoice==="skip"?{choice:"skip",all:!0}:await _askUploadConflict(e,n,j);if(ie&&(_conflictBatchChoice=Y),Y==="skip")throw new Error("Upload cancelled");ue.on_conflict=Y,N=await me()}}if(!N.ok){const j=await N.json().catch(()=>({}));throw new Error(j.error||`Init failed: HTTP ${N.status}`)}const Q=await N.json();a=Q.upload_token,u=Q.filename||null,r=Q.chunk_size||F,p=e.size===0?0:Math.ceil(e.size/r)||1,f=0,l=Q.anon_device_token||null,l&&saveAnonDeviceToken(a,l),d=q}let m=[];for(let E=f;E<p;E++)m.push(E);if(o.resumeToken){for(const E of activeUploads.values())if(E.uploadToken===a){E.status="connecting",renderUploadTray();break}try{const E=await fetchWithFallback(`${API_BASE_URL}/api/v1/upload_session/${a}/status`,{headers:s(l),signal:AbortSignal.timeout(15e3)});if(E.ok){const L=await E.json();Array.isArray(L.missing_chunks)&&(m=L.missing_chunks.filter(z=>z<p).sort((z,C)=>z-C))}}catch{}}const g=E=>Math.max(0,Math.min(r,e.size-E*r)),b=e.size-m.reduce((E,L)=>E+g(L),0);let x=o.reuseId;if(x==null&&o.resumeToken){for(const[E,L]of activeUploads)if(L.uploadToken===o.resumeToken){x=E;break}}const w=x??++uploadIdCounter,y=activeUploads.get(w)||{filename:u||e.name,loaded:b,total:e.size,status:"uploading",speed:null,eta:null,error:null,measuredSpeed:d,paused:!1,cancelled:!1,abortController:null,uploadToken:a,anonDeviceToken:l,chunkSize:r,totalChunks:p,nextChunk:f,destRel:n,ownerType:i,shareToken:c,file:e};y.status="uploading",y.paused=!1,y.cancelled=!1,y.uploadToken=a,y.anonDeviceToken=l,y.chunkSize=r,y.totalChunks=p,y.nextChunk=m.length?m[0]:p,y.loaded=b,d&&(y.measuredSpeed=d),activeUploads.set(w,y);const k=y.runId=(y.runId||0)+1,h=()=>y.runId!==k;i==="user"&&saveInterruptedUpload(a,{uploadToken:a,filename:e.name,destRel:n,totalChunks:p,chunkSize:r,nextChunkIdx:y.nextChunk,ownerType:i,shareToken:c,anonDeviceToken:null,total:e.size}),y.measuredSpeed&&y.measuredSpeed>0&&(y.speed=y.measuredSpeed),renderUploadTray();const v=1,_=6;let $=_concurrencyForSpeed(y.measuredSpeed),S=0,T=null,M=y.speed||0,P=null;function J(){P||(P=setInterval(()=>{if(y.cancelled||O){clearInterval(P),P=null;return}if(y.paused)return;const E=y.speed||0;if(M>0&&E>0){const L=E/M;L<.85&&$>v?$=Math.max(v,$-1):L>=.95&&$<_&&S<$+1&&m.length>0&&($++,T&&T())}M=E},3e3))}const U=new Map;let H=b,ae=Date.now(),re=H;const se=.25,ye=800;function ee(E){H=Math.max(0,Math.min(e.size,H+E)),y.loaded=H;const L=Date.now(),z=L-ae;if(z>=ye){const C=(H-re)/(z/1e3);C>0&&(y.speed=y.speed!=null?se*C+(1-se)*y.speed:C,y.eta=(e.size-H)/y.speed),re=H,ae=L}renderUploadTray()}async function be(E){const L=await E.arrayBuffer(),z=await crypto.subtle.digest("SHA-256",L);return Array.from(new Uint8Array(z)).map(C=>C.toString(16).padStart(2,"0")).join("")}async function le(E){const L=E*r,z=e.slice(L,L+r);let C=null;try{C=await be(z)}catch{}if(y.paused||y.cancelled||h()){const B=new Error("Upload cancelled");throw B.name="AbortError",B}return new Promise((B,R)=>{const I=new XMLHttpRequest;U.set(E,I),y.abortController={abort:()=>{U.forEach(A=>A.abort())}};let q=0;function F(){q>0&&(ee(-q),q=0)}I.upload.onprogress=A=>{if(!A.lengthComputable)return;const D=A.loaded-q;q=A.loaded,D>0&&ee(D)},I.onload=()=>{if(U.delete(E),I.status>=200&&I.status<300){const A=z.size-q;A>0&&ee(A),renderUploadTray(),B()}else{F(),renderUploadTray();let A=`Chunk ${E} failed: HTTP ${I.status}`;try{const D=JSON.parse(I.responseText);D.error&&(A=D.error)}catch{}R(new Error(A))}},I.onerror=()=>{U.delete(E),F(),renderUploadTray(),R(new Error(`Chunk ${E} network error`))},I.onabort=()=>{U.delete(E),F(),renderUploadTray();const A=new Error("Upload cancelled");A.name="AbortError",R(A)},I.open("POST",`${API_BASE_URL}/api/v1/upload_session/${a}/chunk/${E}`),I.setRequestHeader("Content-Type","application/octet-stream"),C&&I.setRequestHeader("X-Chunk-SHA256",C);const oe=s(l);for(const[A,D]of Object.entries(oe))I.setRequestHeader(A,D);I.timeout=9e4,I.ontimeout=()=>{U.delete(E),F(),renderUploadTray(),R(new Error(`Chunk ${E} timed out`))},I.send(z)})}let O=null;const W=new Set;function he(E){W.delete(E),m.includes(E)||(m.push(E),m.sort((L,z)=>L-z))}function xe(){let E=m.length?m[0]:p;return W.forEach(L=>{L<E&&(E=L)}),E}function te(){y.nextChunk=xe(),i==="user"&&saveInterruptedUpload(a,{uploadToken:a,filename:e.name,destRel:n,totalChunks:p,chunkSize:r,nextChunkIdx:y.nextChunk,ownerType:i,shareToken:c,anonDeviceToken:null,total:e.size})}function K(E){return!y.paused&&!h()?!1:(he(E),!0)}async function ve(){for(;;){if(y.cancelled||y.paused||O||h()||!m.length)return;const E=m.shift();W.add(E),te();try{await le(E),W.delete(E)}catch(L){if(L.name==="AbortError"){K(E)||(y.cancelled=!0);return}if(y.cancelled||K(E))return;const z=3;let C=L;for(let B=1;B<=z;B++){if(y.cancelled)return;const R=1500*B;y.status="uploading",y._retrying=!0;for(let I=Math.round(R/1e3);I>0;I--){if(y.cancelled)return;if(K(E)){y._retrying=!1,y.error=null;return}y.error=`Chunk ${E} failed. Retry ${B}/${z} in ${I}s…`,renderUploadTray(),await new Promise(q=>setTimeout(q,1e3))}if(y._retrying=!1,y.cancelled)return;if(K(E)){y.error=null;return}try{await le(E),W.delete(E),C=null,y.error=null,y._retrying=!1;break}catch(I){if(C=I,I.name==="AbortError"){K(E)||(y.cancelled=!0);return}}}if(C){O=C,y.error=C.message,te();return}}}}function _e(){return J(),new Promise(E=>{let L=!1;function z(){!L&&S===0&&(L=!0,clearInterval(P),P=null,E())}T=function(){if(y.cancelled||O||!m.length){z();return}S>=1&&_ulStreamsInUse>=UPLOAD_STREAMS_TOTAL||(S++,_ulStreamsInUse++,ve().finally(()=>{S--,_ulStreamsInUse--,z()}))};const C=Math.min($,m.length);for(let B=0;B<C;B++)T();C===0&&z()})}for(let E=0;await _e(),!(h()||y.paused||y.cancelled||O||E>=2||p===0);E++){let L=[];try{const z=await fetchWithFallback(`${API_BASE_URL}/api/v1/upload_session/${a}/status`,{headers:s(l)});if(z.ok){const C=await z.json();Array.isArray(C.missing_chunks)&&(L=C.missing_chunks)}}catch{}if(!L.length)break;console.warn(`Upload ${a.slice(0,12)}…: server is missing chunks ${L.slice(0,10)}, re-sending`),m=L.filter(z=>z<p).sort((z,C)=>z-C),W.clear(),H=Math.max(0,H-m.reduce((z,C)=>z+g(C),0)),y.loaded=H}if(h()){const E=new Error("Upload paused");throw E.name="PauseSignal",E}if(y.paused&&!y.cancelled){te();const E=new Error("Upload paused");throw E.name="PauseSignal",E}if(y.cancelled){y.status="cancelling",renderUploadTray();try{await Promise.race([fetchWithFallback(`${API_BASE_URL}/api/v1/upload_session/${a}/cancel`,{method:"DELETE",headers:s(l)}),new Promise(E=>setTimeout(E,5e3))])}catch{}throw y.status="cancelled",removeInterruptedUpload(a),l&&removeAnonDeviceToken(a),renderUploadTray(),new Error("Upload cancelled")}if(O)throw y.status="error",y.error=O.message,renderUploadTray(),l&&removeAnonDeviceToken(a),O;y.speed>0&&(_lastUploadSpeed={bps:y.speed,at:Date.now()}),y.status="verifying",y.speed=null,y.eta=null,y.verifyPct=0,y.verifyEta=null,y.verifyBytes=0,y.verifyTotal=e.size,renderUploadTray();let X=null,V=null,ne=0,de=Date.now();const ce=.3;function we(){X||(X=setInterval(async()=>{try{const E=await fetchWithFallback(`${API_BASE_URL}/api/v1/upload_session/${a}/assembly_progress`,{headers:s(l)});if(!E.ok)return;const L=await E.json();if(L.error){clearInterval(X);return}y.verifyPct=L.pct||0,y.verifyBytes=L.bytes_hashed||0,y.verifyTotal=L.total_bytes||e.size;const z=Date.now(),C=(z-de)/1e3;if(C>=.5&&y.verifyBytes>ne){const B=(y.verifyBytes-ne)/C;V=V!=null?ce*B+(1-ce)*V:B,y.verifyEta=V>0?(y.verifyTotal-y.verifyBytes)/V:null,ne=y.verifyBytes,de=z}renderUploadTray(),L.done&&(clearInterval(X),X=null)}catch{}},500))}we();const Z=await fetchWithFallback(`${API_BASE_URL}/api/v1/upload_session/${a}/complete`,{method:"POST",headers:s(l)});if(clearInterval(X),!Z.ok){const E=await Z.json().catch(()=>({}));throw y.status="error",y.error=E.error||`Complete failed: HTTP ${Z.status}`,renderUploadTray(),l&&removeAnonDeviceToken(a),new Error(y.error)}y.loaded=e.size,y.status="done";const pe=getTrayDismissDelay();return pe>0&&!y._dismissScheduled&&(y._dismissScheduled=!0,setTimeout(()=>{activeUploads.delete(w),renderUploadTray()},pe)),y.speed=null,y.eta=null,renderUploadTray(),removeInterruptedUpload(a),l&&removeAnonDeviceToken(a),await Z.json()}const UPLOAD_PARALLEL_MAX=6,UPLOAD_STREAMS_TOTAL=8;let _ulStreamsInUse=0;function _uploadParallel(){try{const e=parseInt(localStorage.getItem("fluxdrop_upload_parallel"),10);return e>=1&&e<=UPLOAD_PARALLEL_MAX?e:1}catch{return 1}}const _parkedDrains=new Map;function _releaseParked(e){const n=_parkedDrains.get(e);n&&(_parkedDrains.delete(e),n())}function _runUploadBatch(e,n,o){let i=0,c=0,s=0;_uploadRunStart();const a=()=>{if(window._uploadQueue?.length>0){const f=window._uploadQueue.shift();return n(),f}return null},l=()=>{--s>0||(_uploadRunEnd(i,c),o(i,c))};async function r(f){for(;f;){try{await uploadChunked(f.file,f.destRel,{ownerType:f.ownerType}),i++,_refreshDirSoon()}catch(d){if(d.name==="PauseSignal"){_parkedDrains.set(f.file,()=>{const u=a();u?r(u):l()});return}d.message!=="Upload cancelled"&&(c++,showMessage(t("upload_failed"),`${f.file.name}: ${d.message||String(d)}`))}f=a()}l()}const p=[e];for(let f=1;f<_uploadParallel();f++){const d=a();if(!d)break;p.push(d)}s=p.length,p.forEach(f=>r(f))}function windowLock(){event.preventDefault(),event.returnValue=""}async function handleUploadForm(e){e.preventDefault();const n=document.getElementById("upload-file");if(!n.files.length){showMessage(t("upload_title"),t("upload_no_file"));return}const o=Array.from(n.files),i=document.getElementById("upload-protected").checked;if(currentPath.startsWith("/cdn")){showMessage(t("upload_title"),t("cdn_upload_unavailable"));return}const c="user",s=document.getElementById("btn-upload-submit"),a=document.getElementById("upload-spinner");function l(){s&&(s.disabled=!0,s.style.opacity="0.6"),a&&(a.style.display="inline")}function r(){s&&(s.disabled=!1,s.style.opacity=""),a&&(a.style.display="none")}l();const p=currentPath.endsWith("/")?currentPath:currentPath+"/",f=o.map(d=>{const u=d.webkitRelativePath||d.name;return{file:d,destRel:p+u,ownerType:c,isProtected:i}});if(f.length===1){_uploadRunStart();try{const d=uploadChunked(f[0].file,f[0].destRel,{ownerType:c});setTimeout(r,600),await d,r(),_uploadRunEnd(1,0),showMessage(t("upload_successful"),t("upload_success_msg",{name:f[0].file.name})),loadDirectory(currentPath,{quiet:!0})}catch(d){if(r(),d.name==="PauseSignal"||d.message==="Upload cancelled"){_uploadRunEnd(0,0);return}_uploadRunEnd(0,1),showMessage(t("upload_failed"),d.message||String(d))}}else{const[d,...u]=f;window._uploadQueue=[...window._uploadQueue||[],...u];const m=()=>{const g=document.getElementById("btn-show-queue"),b=document.getElementById("queue-count");if(g&&b){const x=window._uploadQueue;x.length>0?(g.classList.remove("hidden"),b.textContent=x.length):g.classList.add("hidden")}};m(),setTimeout(r,400),_lastUploadBatchCount+=f.length,_runUploadBatch(d,m,()=>{_lastUploadBatchCount=0}),showMessage(t("queued"),t("upload_queued_msg",{n:o.length}))}n.value=""}const activeUploads=new Map;let uploadIdCounter=0;function formatSpeed(e){return e<1024?e.toFixed(0)+" B/s":e<1048576?(e/1024).toFixed(1)+" KB/s":e<1073741824?(e/1048576).toFixed(1)+" MB/s":(e/1073741824).toFixed(2)+" GB/s"}function formatEta(e){if(!isFinite(e)||e<0)return"…";const n=t("unit_s"),o=t("unit_m"),i=t("unit_h");return e<60?Math.ceil(e)+n:e<3600?Math.floor(e/60)+o+" "+Math.ceil(e%60)+n:Math.floor(e/3600)+i+" "+Math.floor(e%3600/60)+o}function renderUploadTray(){let e=document.getElementById("ul-tray");if(e||(e=document.createElement("div"),e.id="ul-tray",e.style.cssText=`
            position:fixed; bottom:0; left:1rem; width:340px; max-height:60vh;
            overflow-y:auto; background:#1e293b; border-radius:12px 12px 0 0;
            box-shadow:0 -4px 24px rgba(0,0,0,0.4); z-index:900; /* below dialogs (.modal-overlay 1000+) */
            font-family:Inter,sans-serif; font-size:13px; color:#e2e8f0;
        `,document.body.appendChild(e),e.classList.add("fd-tray-in"),e.addEventListener("animationend",()=>e.classList.remove("fd-tray-in"),{once:!0})),activeUploads.size===0){e.innerHTML.trim()!==""&&window.fdCollapseTray(e).then(()=>{activeUploads.size===0&&(e.innerHTML="")});return}e.classList.remove("fd-tray-closing");let n=e.querySelector(".ul-tray-header");n||(n=document.createElement("div"),n.className="ul-tray-header",n.style.cssText="padding:10px 14px 6px;font-weight:700;font-size:14px;border-bottom:1px solid #334155;display:flex;justify-content:space-between;align-items:center;",n.innerHTML='<span class="ul-count"></span><span style="cursor:pointer;opacity:.6" id="ul-tray-close">✕</span>',e.prepend(n),n.querySelector("#ul-tray-close").addEventListener("click",async()=>{await window.fdCollapseTray(e),e.innerHTML=""})),n.querySelector(".ul-count").textContent=t("tray_uploads",{n:activeUploads.size}),e.querySelectorAll(".ul-row").forEach(o=>{activeUploads.has(+o.dataset.ulId)||o.remove()});for(const[o,i]of activeUploads){const c=i.total?Math.round(i.loaded/i.total*100):0,s=formatBytes(i.loaded),a=i.total?formatBytes(i.total):"?";let l=e.querySelector(`.ul-row[data-ul-id="${+o}"]`);if(!l){l=document.createElement("div"),l.className="ul-row",l.dataset.ulId=o,l.style.cssText="padding:10px 14px;border-bottom:1px solid #1e293b",l.innerHTML=`
                <div style="display:flex;justify-content:space-between;margin-bottom:4px">
                    <span class="ul-name" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:160px"></span>
                    <span class="ul-bytes" style="color:#94a3b8"></span>
                </div>
                <div style="background:#334155;border-radius:4px;height:6px;margin-bottom:6px">
                    <div class="ul-bar" style="background:#15803d;height:6px;border-radius:4px;width:0%;transition:width .2s"></div>
                </div>
                <div style="display:flex;justify-content:space-between;align-items:center">
                    <span class="ul-status" style="color:#64748b"></span>
                    <div class="ul-actions"></div>
                </div>`,e.appendChild(l),requestAnimationFrame(()=>{e.scrollTop=e.scrollHeight});const b=l.querySelector(".ul-actions"),x=document.createElement("button");x.textContent=t("dl_dismiss"),x.style.cssText="background:#64748b;color:#fff;border:none;border-radius:5px;padding:2px 8px;cursor:pointer;font-size:11px",x.addEventListener("click",()=>{activeUploads.delete(o),renderUploadTray()});const w=document.createElement("button");w.textContent="⏸ "+t("ul_pause"),w.style.cssText="background:#f59e0b;color:#fff;border:none;border-radius:5px;padding:2px 8px;cursor:pointer;font-size:11px",w.addEventListener("click",()=>{i.paused=!0,i.status="paused",i.abortController&&i.abortController.abort(),renderUploadTray()});const y=document.createElement("button");y.textContent="▶ "+t("im_resume"),y.style.cssText="background:#15803d;color:#fff;border:none;border-radius:5px;padding:2px 8px;cursor:pointer;font-size:11px",y.addEventListener("click",()=>{i.paused=!1,i.cancelled=!1,i.status="uploading",renderUploadTray(),uploadChunked(i.file,i.destRel,{ownerType:i.ownerType,shareToken:i.shareToken,resumeToken:i.uploadToken,resumeFromChunk:i.nextChunk,resumeChunkSize:i.chunkSize,resumeAnonToken:i.anonDeviceToken,reuseId:o}).then(()=>{_refreshDirSoon(),_releaseParked(i.file)}).catch(h=>{if(h.name!=="PauseSignal"){if(h.message==="Upload cancelled"){_releaseParked(i.file);return}showMessage(t("upload_failed"),h.message),_releaseParked(i.file)}})});const k=document.createElement("button");k.textContent="✕ "+t("ul_cancel"),k.style.cssText="background:#dc2626;color:#fff;border:none;border-radius:5px;padding:2px 8px;cursor:pointer;font-size:11px;margin-left:4px",k.addEventListener("click",()=>{const h=i.paused;if(i.status="cancelling",renderUploadTray(),i.cancelled=!0,i.paused=!1,i.abortController&&i.abortController.abort(),!h)return;const v={};authToken&&(v.Authorization=`Bearer ${authToken}`),i.anonDeviceToken&&(v["X-Anon-Device-Token"]=i.anonDeviceToken),Promise.race([fetchWithFallback(`${API_BASE_URL}/api/v1/upload_session/${i.uploadToken}/cancel`,{method:"DELETE",headers:v}),new Promise(_=>setTimeout(_,5e3))]).catch(()=>{}).then(_=>{i.status=_&&_.status===409?"done":"cancelled",removeInterruptedUpload(i.uploadToken),i.anonDeviceToken&&removeAnonDeviceToken(i.uploadToken),renderUploadTray(),_releaseParked(i.file)})}),b.appendChild(w),b.appendChild(y),b.appendChild(k),b.appendChild(x),l._dismissBtn=x,l._pauseBtn=w,l._resumeBtn=y,l._cancelBtn=k,l._actionsDiv=b}const r={uploading:"⬆",connecting:"⏳",verifying:"🔍",done:"✅",error:"⚠",paused:"⏸",cancelling:"⏳",cancelled:"🚫"};l.querySelector(".ul-name").textContent=(r[i.status]||"")+" "+i.filename,l.querySelector(".ul-bytes").textContent=`${s} / ${a}`;const p=l.querySelector(".ul-bar"),f=i.status==="verifying"&&i.verifyPct!=null&&i.verifyPct>0?i.verifyPct:c;p.style.width=f+"%",p.style.background=i._retrying||i.status==="paused"||i.status==="cancelling"?"#f59e0b":i.status==="error"||i.status==="cancelled"?"#ef4444":i.status==="verifying"?"#a78bfa":"#22c55e",p.style.animation=i._retrying?"fd-retry-pulse 1s ease-in-out infinite":"";let d=i.status;if(i.status==="uploading"){const b=[];i.speed!=null&&b.push(formatSpeed(i.speed)),i.eta!=null&&b.push(t("tray_eta",{t:formatEta(i.eta)})),b.length?d=b.join(" · "):i._retrying&&i.error&&(d="🔄 "+i.error)}else if(i.status==="verifying")if(i.verifyPct!=null&&i.verifyPct>0){const b=[t("ul_verifying_pct",{pct:i.verifyPct.toFixed(0)})];i.verifyEta!=null&&b.push(t("tray_eta",{t:formatEta(i.verifyEta)})),i.verifyBytes&&i.verifyTotal&&b.push(`${formatBytes(i.verifyBytes)} / ${formatBytes(i.verifyTotal)}`),d=b.join(" · ")}else d=t("ul_verifying");else i.status==="connecting"?d=t("ul_connecting"):i.status==="paused"?d=t("ul_paused_hint"):i.status==="cancelling"?d=t("ul_cancelling"):i.status==="error"?d="⚠ "+(i.error||t("tray_failed")):i.status==="cancelled"?d=t("ul_cancelled"):i.status==="done"&&(d=t("tray_done"));l.querySelector(".ul-status").textContent=d;const u=i.status==="uploading"||i.status==="verifying",m=i.status==="paused",g=i.status==="done"||i.status==="error"||i.status==="cancelled";l._pauseBtn.style.display=u?"":"none",l._resumeBtn.style.display=m?"":"none",l._cancelBtn.style.display=u||m?"":"none",l._dismissBtn.style.display=g?"":"none"}}function uploadFormData(e,n){return new Promise((o,i)=>{const c=++uploadIdCounter,a={filename:(()=>{for(const[,d]of n.entries())if(d instanceof File)return d.name;return"file"})(),loaded:0,total:0,status:"uploading",speed:null,eta:null,error:null};activeUploads.set(c,a),renderUploadTray();const l=new XMLHttpRequest;let r=Date.now(),p=0,f=r;l.upload.addEventListener("progress",d=>{a.loaded=d.loaded,a.total=d.total||0;const u=Date.now(),m=(u-f)/1e3;if(m>=.5){const g=d.loaded-p;a.speed=g/m,a.eta=a.speed>0&&a.total?(a.total-d.loaded)/a.speed:null,p=d.loaded,f=u}renderUploadTray()}),l.addEventListener("load",()=>{if(l.status>=200&&l.status<300){a.loaded=a.total,a.status="done";const d=getTrayDismissDelay();d>0&&!a._dismissScheduled&&(a._dismissScheduled=!0,setTimeout(()=>{activeUploads.delete(c),renderUploadTray()},d)),a.speed=null,a.eta=null,renderUploadTray();try{o(JSON.parse(l.responseText))}catch{o(l.responseText)}}else a.status="error",a.error=`HTTP ${l.status}`,renderUploadTray(),i(new Error(`Upload failed: ${l.status}`))}),l.addEventListener("error",()=>{const d=new XMLHttpRequest;d.upload.addEventListener("progress",u=>{a.loaded=u.loaded,a.total=u.total||0,renderUploadTray()}),d.addEventListener("load",()=>{if(d.status>=200&&d.status<300){a.loaded=a.total,a.status="done";const u=getTrayDismissDelay();u>0&&!a._dismissScheduled&&(a._dismissScheduled=!0,setTimeout(()=>{activeUploads.delete(c),renderUploadTray()},u)),a.speed=null,a.eta=null,renderUploadTray();try{o(JSON.parse(d.responseText))}catch{o(d.responseText)}}else a.status="error",a.error=`HTTP ${d.status}`,renderUploadTray(),i(new Error(`Upload failed: ${d.status}`))}),d.addEventListener("error",()=>{a.status="error",a.error="Network error",renderUploadTray(),i(new Error("Upload failed: network error"))}),authToken&&d.setRequestHeader("Authorization",`Bearer ${authToken}`),d.open("POST",`${API_HTTP}${e}`),authToken&&d.setRequestHeader("Authorization",`Bearer ${authToken}`),d.send(n)}),l.open("POST",`${API_BASE_URL}${e}`),authToken&&l.setRequestHeader("Authorization",`Bearer ${authToken}`),l.send(n)})}async function handleRegister(e){e.preventDefault();const n=document.getElementById("reg-username").value,o=document.getElementById("reg-nickname").value,i=document.getElementById("reg-email").value,c=document.getElementById("reg-password").value,s=e.target.querySelector('button[type="submit"]'),a=s?s.textContent:"";s&&(s.disabled=!0,s.innerHTML=`<span class="fd-btn-spin" aria-hidden="true"></span>${t("registering")}`);const l=showSpinnerOverlay(t("registering"),{minMs:600});try{await apiCall("/auth/register","POST",{username:n,nickname:o,email:i,password:c},!1),l(),showMessage(t("register_success_title"),t("register_success_body"));const r=document.getElementById("fd-auth-modal");r?r.querySelector("#fd-tab-login")?.click():renderApp("login")}catch(r){l(),showMessage(t("register_failed_title"),r.message)}finally{s&&(s.disabled=!1,s.textContent=a)}}async function handleLogin(e){e.preventDefault();const n=document.getElementById("username").value,o=document.getElementById("password").value;try{const i=await apiCall("/auth/login","POST",{username:n,password:o},!1);authToken=i.token,currentUsername=i.username,localStorage.getItem("fluxdrop_last_user")!==i.username&&_resetBrowsePath(),localStorage.setItem("fluxdrop_last_user",i.username),isAdmin=!!i.is_admin,_canPublish=null,localStorage.removeItem("fluxdrop_lang_synced");{const a=document.getElementById("btn-browse-cdn");a&&(a.style.display=isAdmin?"":"none")}localStorage.setItem("fluxdrop_token",authToken),localStorage.setItem("fluxdrop_is_admin",i.is_admin?"1":"0"),localStorage.setItem("fluxdrop_username",currentUsername),_syncLangToServer(),i.id?localStorage.setItem("fluxdrop_user_id",String(i.id)):localStorage.removeItem("fluxdrop_user_id");const c=document.getElementById("fd-auth-modal");c&&window.fdCloseOverlay(c),delete appRoot.dataset.fdLanding;const s=`fluxdrop_welcomed_${currentUsername}`;localStorage.getItem(s)?renderApp():(localStorage.setItem(s,"1"),renderApp(),_showWelcomeScreen())}catch(i){showMessage(t("login_failed"),i.message)}}function _showWelcomeScreen(){const e=()=>{if(document.querySelector('[id^="pam-"]')?.closest('[style*="z-index:10001"]')){setTimeout(e,400);return}_doShowWelcome()};setTimeout(e,300)}function _doShowWelcome(){const e=document.createElement("div");e.id="fd-welcome-overlay",e.style.cssText=["position:fixed;top:0;left:0;width:100%;height:100%;z-index:10200","background:rgba(15,23,42,.72);display:flex;align-items:center;justify-content:center;padding:1rem","animation:fadeIn .25s ease"].join(";");const n=[["📁",t("welcomer_card_lable1"),t("welcomer_card_desc1")],["⬆",t("welcomer_card_lable2"),t("welcomer_card_desc2")],["📁➡📄",t("welcomer_card_lable3"),t("welcomer_card_desc3")],["👁",t("welcomer_card_lable4"),t("welcomer_card_desc4")],["🔗",t("welcomer_card_lable5"),t("welcomer_card_desc5")],["🗑",t("welcomer_card_lable6"),t("welcomer_card_desc6",{days:_lastKnownRetentionDays})],["⬇",t("welcomer_card_lable7"),t("welcomer_card_desc7")],["🔒",t("welcomer_card_lable8"),t("welcomer_card_desc8")],["👤",t("welcomer_card_lable9"),t("welcomer_card_desc9")],...isAdmin?[["📡",t("welcomer_card_lable10"),t("welcomer_card_desc10")]]:[]];if(e.setAttribute("role","dialog"),e.setAttribute("aria-modal","true"),e.setAttribute("aria-labelledby","fd-welcome-title"),e.innerHTML=`
        <div style="background:#fff;border-radius:1.25rem;width:100%;max-width:740px;
                    max-height:92vh;display:flex;flex-direction:column;overflow:hidden;
                    box-shadow:0 32px 64px rgba(0,0,0,.45)">
            <!-- Header -->
            <div style="background:linear-gradient(135deg,#1e40af,#4f46e5);padding:1.75rem 2rem 1.5rem;flex-shrink:0">
                <div style="display:flex;align-items:center;gap:.9rem;margin-bottom:.5rem">
                    <img src="/fluxdrop_pp/icon-128.png" width="44" height="44" style="width:44px;height:44px" alt="">
                    <h2 id="fd-welcome-title" style="color:white;font-size:1.55rem;font-weight:800;margin:0">${t("welcomer_lable")}</h2>
                </div>
                <p style="color:rgba(255,255,255,.82);margin:0;font-size:.95rem;line-height:1.6">
                    ${t("welcomer_desc")}
                </p>
            </div>
            <!-- Feature grid -->
            <div tabindex="0" style="overflow-y:auto;flex:1;padding:1.5rem 2rem">
                <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:1rem">
                    ${n.map(([o,i,c])=>`
                        <div style="display:flex;gap:.75rem;padding:.9rem 1rem;background:#f8fafc;
                                    border-radius:.75rem;border:1px solid #e2e8f0;align-items:flex-start">
                            <div aria-hidden="true" style="font-size:1.4rem;flex-shrink:0;line-height:1;margin-top:.1rem">${o}</div>
                            <div>
                                <div style="font-weight:700;color:#1e293b;font-size:.95rem;margin-bottom:.25rem">${i}</div>
                                <div style="color:#475569;font-size:.85rem;line-height:1.55">${c}</div>
                            </div>
                        </div>`).join("")}
                </div>
                <div style="margin-top:1.25rem;padding:1rem 1.25rem;background:#eff6ff;border-radius:.75rem;
                            border:1px solid #bfdbfe;font-size:.88rem;color:#1e40af;line-height:1.6">
                    ${t("welcomer_tip")}
                </div>
            </div>
            <!-- Footer -->
            <div style="padding:1rem 2rem;border-top:1px solid #e2e8f0;display:flex;justify-content:flex-end;flex-shrink:0">
                <button id="fd-welcome-ok" class="btn" style="padding:.7rem 2rem;font-size:.95rem">
                    ${t("welcomer_btn")}
                </button>
            </div>
        </div>`,e.querySelectorAll("a[data-policy]").forEach(o=>{o.href="#",o.style.cssText="color:inherit;text-decoration:underline",o.addEventListener("click",i=>{i.preventDefault(),e.remove(),showPolicyModal(o.dataset.policy)})}),!document.getElementById("fd-fadein-style")){const o=document.createElement("style");o.id="fd-fadein-style",o.textContent="@keyframes fadeIn{from{opacity:0}to{opacity:1}}",document.head.appendChild(o)}document.body.appendChild(e),e.querySelector("#fd-welcome-ok").addEventListener("click",()=>e.remove()),e.addEventListener("click",o=>{o.target===e&&e.remove()})}async function handleLogout(){try{await apiCall("/auth/logout","POST")}catch(e){console.error("Logout failed on server, but logging out client-side anyway.",e)}finally{authToken=null,currentUsername=null,isAdmin=!1,localStorage.removeItem("fluxdrop_token"),localStorage.removeItem("fluxdrop_is_admin"),localStorage.removeItem("fluxdrop_username"),localStorage.removeItem("fluxdrop_user_id"),_resetBrowsePath(),renderApp()}}function _showAvatarEditor(e,n){const s=document.createElement("div");s.style.cssText="position:fixed;inset:0;background:rgba(0,0,0,.78);display:flex;align-items:center;justify-content:center;z-index:20000;font-family:Inter,sans-serif",s.innerHTML=`
        <div style="background:#1e293b;border-radius:14px;overflow:hidden;
                    width:340px;max-width:96vw;
                    box-shadow:0 24px 64px rgba(0,0,0,.65)">
            <!-- Header -->
            <div style="display:flex;justify-content:space-between;align-items:center;
                        padding:13px 16px;border-bottom:1px solid #334155">
                <span style="color:#e2e8f0;font-weight:700;font-size:14px">✂ ${t("avatar_crop_title")}</span>
                <button id="aed-x" style="background:rgba(255,255,255,.1);border:none;color:#e2e8f0;
                    border-radius:50%;width:26px;height:26px;cursor:pointer;font-size:15px;
                    display:flex;align-items:center;justify-content:center">✕</button>
            </div>
            <!-- Canvas -->
            <div style="padding:16px 20px;display:flex;flex-direction:column;align-items:center;gap:10px">
                <canvas id="aed-cv" width="300" height="300"
                    style="border-radius:8px;cursor:grab;touch-action:none;
                           max-width:calc(96vw - 40px);max-height:calc(96vw - 40px)"></canvas>
                <p style="margin:0;font-size:11px;color:#475569;text-align:center">
                    ${t("avatar_crop_hint")}
                </p>
            </div>
            <!-- Footer -->
            <div style="display:flex;justify-content:space-between;align-items:center;
                        gap:8px;padding:13px 16px;border-top:1px solid #334155">
                <button id="aed-reset"
                    style="background:#334155;color:#cbd5e1;border:none;border-radius:7px;
                           padding:7px 14px;cursor:pointer;font-size:13px">${t("avatar_crop_reset")}</button>
                <div style="display:flex;gap:8px">
                    <button id="aed-cancel"
                        style="background:#334155;color:#cbd5e1;border:none;border-radius:7px;
                               padding:7px 14px;cursor:pointer;font-size:13px">${t("cancel")}</button>
                    <button id="aed-ok"
                        style="background:#2563eb;color:#fff;border:none;border-radius:7px;
                               padding:7px 18px;cursor:pointer;font-size:13px;font-weight:600">
                        ${t("avatar_set_photo")}
                    </button>
                </div>
            </div>
        </div>`,document.body.appendChild(s);const a=s.querySelector("#aed-cv"),l=a.getContext("2d"),r=new Image;let p=URL.createObjectURL(e),f=0,d=0,u=1,m=1;function g(){l.clearRect(0,0,300,300),l.save(),l.translate(300/2+f,300/2+d),l.scale(u,u),l.drawImage(r,-r.naturalWidth/2,-r.naturalHeight/2),l.restore(),l.save(),l.fillStyle="rgba(0,0,0,0.52)",l.beginPath(),l.rect(0,0,300,300),l.arc(300/2,300/2,130,0,Math.PI*2,!0),l.fill("evenodd"),l.strokeStyle="rgba(96,165,250,0.85)",l.lineWidth=2,l.beginPath(),l.arc(300/2,300/2,130,0,Math.PI*2),l.stroke(),l.restore()}function b(){const $=r.naturalWidth*u/2,S=r.naturalHeight*u/2,T=Math.max(0,$-130),M=Math.max(0,S-130);f=Math.max(-T,Math.min(T,f)),d=Math.max(-M,Math.min(M,d))}r.onload=()=>{m=Math.max(260/r.naturalWidth,260/r.naturalHeight),u=m,f=0,d=0,g()},r.src=p;let x=null;a.addEventListener("mousedown",$=>{x={sx:$.clientX,sy:$.clientY,ox:f,oy:d},a.style.cursor="grabbing"});const w=$=>{x&&(f=x.ox+($.clientX-x.sx),d=x.oy+($.clientY-x.sy),b(),g())},y=()=>{x=null,a.style.cursor="grab"};window.addEventListener("mousemove",w),window.addEventListener("mouseup",y),a.addEventListener("wheel",$=>{$.preventDefault(),u=Math.max(m,Math.min(u*($.deltaY<0?1.1:.9),m*10)),b(),g()},{passive:!1});const k={};let h=null,v=null;a.addEventListener("touchstart",$=>{$.preventDefault(),[...$.changedTouches].forEach(T=>{k[T.identifier]={x:T.clientX,y:T.clientY}});const S=Object.keys(k);if(S.length===2){const[T,M]=S.map(P=>k[P]);h=Math.hypot(M.x-T.x,M.y-T.y),v=u}if(S.length===1){const T=$.changedTouches[0];x={sx:T.clientX,sy:T.clientY,ox:f,oy:d}}},{passive:!1}),a.addEventListener("touchmove",$=>{$.preventDefault(),[...$.changedTouches].forEach(T=>{k[T.identifier]={x:T.clientX,y:T.clientY}});const S=Object.keys(k);if(S.length===2&&h){const[T,M]=S.map(J=>k[J]),P=Math.hypot(M.x-T.x,M.y-T.y);u=Math.max(m,Math.min(v*P/h,m*10))}else if(S.length===1&&x){const T=$.changedTouches[0];f=x.ox+(T.clientX-x.sx),d=x.oy+(T.clientY-x.sy)}b(),g()},{passive:!1}),a.addEventListener("touchend",$=>{[...$.changedTouches].forEach(S=>{delete k[S.identifier]}),Object.keys(k).length<2&&(h=null,v=null),Object.keys(k).length===0&&(x=null)});function _(){window.removeEventListener("mousemove",w),window.removeEventListener("mouseup",y),URL.revokeObjectURL(p),s.remove()}s.querySelector("#aed-x").addEventListener("click",_),s.querySelector("#aed-cancel").addEventListener("click",_),s.querySelector("#aed-reset").addEventListener("click",()=>{u=m,f=0,d=0,g()}),s.querySelector("#aed-ok").addEventListener("click",()=>{const $=document.createElement("canvas");$.width=$.height=600;const S=$.getContext("2d"),T=600/260;S.translate((130+f)*T,(130+d)*T),S.scale(u*T,u*T),S.drawImage(r,-r.naturalWidth/2,-r.naturalHeight/2),$.toBlob(M=>{_(),M&&n(M)},"image/jpeg",.88)})}function openProfileMenu(){const e=document.getElementById("profile-menu-modal");if(e){e.remove();return}const n=document.getElementById("fd-info-panel");n&&window.fdCloseFloatingPanel(n);const o=document.createElement("div");o.id="profile-menu-modal",o.setAttribute("role","dialog"),o.setAttribute("aria-label",t("profile")),o.className="fd-profile-overlay",o.style.cssText="position:fixed;inset:0;z-index:8000;display:flex;align-items:flex-start;justify-content:flex-end;padding:70px 1rem 0 0",o.innerHTML=`
        <div id="profile-menu-panel" data-fd-dark="surface" style="background:white;border-radius:14px;box-shadow:0 8px 32px rgba(0,0,0,0.18);min-width:260px;overflow:hidden;animation:fadeSlideDown .15s ease">
            <div style="background:linear-gradient(135deg,#3b82f6,#6366f1);padding:18px 20px;display:flex;align-items:center;gap:12px" data-fd-dark="header">
                <!-- Avatar with fallback emoji -->
                <div style="width:46px;height:46px;border-radius:50%;overflow:hidden;
                            background:rgba(255,255,255,0.25);flex-shrink:0;
                            display:flex;align-items:center;justify-content:center;font-size:22px">
                    <img id="pm-avatar-img"
                         src="${_avatarUrl()}"
                         style="width:46px;height:46px;object-fit:cover;display:block"
                         onerror="this.style.display='none';this.nextElementSibling.style.display='flex'"
                         alt="">
                    <span id="pm-avatar-fallback"
                          style="display:none;width:100%;height:100%;
                                 align-items:center;justify-content:center;font-size:22px">👤</span>
                </div>
                <div>
                    <div style="color:white;font-weight:700;font-size:15px">${currentUsername}</div>
                    <div style="color:rgba(255,255,255,0.75);font-size:12px">${t("menu_account_info_fluxdrop")}</div>
                </div>
            </div>
            <div id="pm-quota-bar" style="padding:10px 16px 6px;border-bottom:1px solid var(--fd-border,#e2e8f0)">
                <div style="font-size:11px;color:#94a3b8;margin-bottom:4px">${t("menu_account_info_storage_loading")}</div>
                <div style="background:#e2e8f0;border-radius:4px;height:5px;overflow:hidden">
                    <div id="pm-quota-fill" style="height:100%;border-radius:4px;background:#2563eb;width:0%;transition:width .4s"></div>
                </div>
            </div>
            <div style="padding:8px 0">
                <button class="profile-menu-item" id="pm-profile">${t("menu_account_info_profile")}</button>
                <button class="profile-menu-item" id="pm-shares">${t("menu_account_info_links")}</button>
                <button class="profile-menu-item" id="pm-beacon">${t("menu_account_info_ip_beacon")}</button>
                <button class="profile-menu-item" id="pm-status">${t("menu_account_info_status")}</button>
                <div style="height:1px;background:var(--fd-border,#f1f5f9);margin:4px 0"></div>
                ${isAdmin?`<button class="profile-menu-item" id="pm-admin">${t("menu_account_info_admin_panel")}</button>`:""}
                <button class="profile-menu-item" id="pm-logout" style="color:#ef4444">${t("menu_account_info_logout")}</button>
            </div>
        </div>`;const i=document.createElement("style");i.textContent=`
        .profile-menu-item{display:block;width:100%;text-align:left;padding:10px 20px;background:none;border:none;font-size:14px;cursor:pointer;color:#1e293b;transition:background .15s}
        .profile-menu-item:hover{background:#f8fafc}
        @keyframes fadeSlideDown{from{opacity:0;transform:translateY(-8px)}to{opacity:1;transform:translateY(0)}}`,o.appendChild(i),document.body.appendChild(o),o.addEventListener("click",c=>{c.target===o&&window.fdCloseOverlay(o)}),document.getElementById("pm-profile").addEventListener("click",()=>{o.remove(),openProfilePanel()}),document.getElementById("pm-quota-bar").style.cursor="pointer",document.getElementById("pm-quota-bar").title=t("pp_open_space_analyzer"),document.getElementById("pm-quota-bar").addEventListener("click",()=>{window.fdCloseOverlay(o),openSpaceAnalyzer()}),document.getElementById("pm-shares").addEventListener("click",()=>{o.remove(),openShareManager()}),document.getElementById("pm-beacon").addEventListener("click",()=>{o.remove(),window.location.href="/beacon/ui"}),document.getElementById("pm-status").addEventListener("click",()=>{o.remove(),window.location.href="/status"}),document.getElementById("pm-logout").addEventListener("click",()=>{o.remove(),handleLogout()}),isAdmin&&document.getElementById("pm-admin")?.addEventListener("click",()=>{o.remove(),openAdminPanel()}),apiCall("/api/v1/me","GET").then(c=>{const s=document.getElementById("pm-quota-bar"),a=document.getElementById("pm-quota-fill");if(!s||!a)return;const l=c.usage_bytes||0,r=c.quota_bytes||1,p=Math.min(100,l/r*100),f=p>=95?"#ef4444":p>=75?"#f59e0b":"#3b82f6",d=u=>u>=1073741824?(u/1073741824).toFixed(1)+" GB":u>=1048576?(u/1048576).toFixed(1)+" MB":(u/1024).toFixed(0)+" KB";s.querySelector("div").textContent=`${t("menu_account_info_storage")} ${d(l)} ${t("quota_of_word")} ${d(r)} (${p.toFixed(0)}%)`,a.style.width=p.toFixed(1)+"%",a.style.background=f}).catch(()=>{const c=document.getElementById("pm-quota-bar");c&&(c.querySelector("div").textContent=t("menu_account_info_storage")+" unavailable")})}async function openProfilePanel(){const e=document.getElementById("profile-panel-overlay");if(e){e.remove();return}const n=document.createElement("div");n.className="modal-overlay",n.id="profile-panel-overlay",n.style.zIndex="9000",n.innerHTML=`
        <div data-fd-dark="surface" style="background:white;border-radius:16px;width:95vw;max-width:500px;
                    overflow:hidden;box-shadow:0 20px 60px rgba(0,0,0,0.3);display:flex;flex-direction:column;max-height:90vh">
            <div style="background:linear-gradient(135deg,#3b82f6,#6366f1);padding:18px 24px;
                        display:flex;align-items:center;justify-content:space-between;flex-shrink:0">
                <div style="color:white;font-weight:700;font-size:18px">${t("menu_account_info_profile")}</div>
                <button id="pp-close" style="background:rgba(255,255,255,.2);border:none;border-radius:50%;
                    width:32px;height:32px;color:white;font-size:18px;cursor:pointer;
                    display:flex;align-items:center;justify-content:center">✕</button>
            </div>
            <div style="overflow-y:auto;flex:1;padding:20px 24px;display:grid;gap:20px">
                <!-- Quota card -->
                <div id="pp-quota-card" data-fd-dark="surface2" style="background:#f8fafc;border-radius:10px;padding:14px 16px">
                    ${_loadingHtml("4px 0")}
                </div>

                <!-- Edit profile section -->
                <div>
                    <div style="font-size:13px;font-weight:700;color:#374151;margin-bottom:10px;
                                text-transform:uppercase;letter-spacing:.05em">${t("profile_info_profile_info")}</div>

                    <!-- Profile picture -->
                    <div style="display:flex;align-items:center;gap:14px;margin-bottom:12px">
                        <div id="pp-avatar-wrap" style="position:relative;flex-shrink:0">
                            <img id="pp-avatar-img"
                                 src="${_avatarUrl()}"
                                 style="width:64px;height:64px;border-radius:50%;object-fit:cover;
                                        border:2px solid #e2e8f0;background:#f1f5f9"
                                 onerror="this.style.display='none';document.getElementById('pp-avatar-fallback').style.display='flex'"
                                 alt="${t("pp_avatar_alt")}">
                            <div id="pp-avatar-fallback"
                                 style="display:none;width:64px;height:64px;border-radius:50%;
                                        background:#dbeafe;border:2px solid #e2e8f0;
                                        align-items:center;justify-content:center;font-size:28px">👤</div>
                        </div>
                        <div style="display:grid;gap:6px">
                            <label id="pp-avatar-btn" class="btn"
                                   style="padding:5px 12px;font-size:12px;cursor:pointer;display:inline-block">
                                ${t("avatar_change_photo")}
                                <input type="file" id="pp-avatar-file" accept="image/*"
                                       style="display:none">
                            </label>
                            <button id="pp-avatar-remove"
                                    style="background:none;border:none;color:#94a3b8;font-size:12px;
                                           cursor:pointer;text-align:left;padding:0;text-decoration:underline">
                                ${t("avatar_remove_photo")}
                            </button>
                            <div id="pp-avatar-msg" style="font-size:11px;color:#94a3b8">
                                ${t("avatar_hint")}
                            </div>
                        </div>
                    </div>

                    <div style="display:grid;gap:10px">
                        <label style="font-size:13px;font-weight:600;color:#374151">${t("profile_info_nickname")}
                            <input id="pp-nickname" type="text" placeholder="${t("loading")}"
                                style="display:block;width:100%;margin-top:4px;padding:7px 10px;
                                       border:1px solid #e2e8f0;border-radius:8px;font-size:14px;
                                       box-sizing:border-box;font-family:Inter,sans-serif">
                        </label>
                        <label style="font-size:13px;font-weight:600;color:#374151">${t("email")}
                            <input id="pp-email" type="email" placeholder="${t("loading")}"
                                style="display:block;width:100%;margin-top:4px;padding:7px 10px;
                                       border:1px solid #e2e8f0;border-radius:8px;font-size:14px;
                                       box-sizing:border-box;font-family:Inter,sans-serif">
                        </label>
                        <div id="pp-profile-msg" style="display:none;font-size:13px;border-radius:6px;padding:6px 10px"></div>
                        <button id="pp-save-profile" class="btn" style="justify-self:end;padding:.5rem 1.25rem">${t("save_changes")}</button>
                    </div>
                </div>

                <hr style="border:none;border-top:1px solid var(--fd-border,#e2e8f0);margin:0">

                <!-- Change password section -->
                <div>
                    <div style="font-size:13px;font-weight:700;color:#374151;margin-bottom:10px;
                                text-transform:uppercase;letter-spacing:.05em">${t("change_password")}</div>
                    <div style="display:grid;gap:10px">
                        <label style="font-size:13px;font-weight:600;color:#374151">${t("current_pw")}
                            <input id="pp-cur-pw" type="password" autocomplete="current-password"
                                style="display:block;width:100%;margin-top:4px;padding:7px 10px;
                                       border:1px solid #e2e8f0;border-radius:8px;font-size:14px;
                                       box-sizing:border-box;font-family:Inter,sans-serif">
                        </label>
                        <label style="font-size:13px;font-weight:600;color:#374151">${t("new_password")}
                            <input id="pp-new-pw" type="password" autocomplete="new-password"
                                style="display:block;width:100%;margin-top:4px;padding:7px 10px;
                                       border:1px solid #e2e8f0;border-radius:8px;font-size:14px;
                                       box-sizing:border-box;font-family:Inter,sans-serif">
                        </label>
                        <label style="font-size:13px;font-weight:600;color:#374151">${t("profile_info_password_confirm")}
                            <input id="pp-confirm-pw" type="password" autocomplete="new-password"
                                style="display:block;width:100%;margin-top:4px;padding:7px 10px;
                                       border:1px solid #e2e8f0;border-radius:8px;font-size:14px;
                                       box-sizing:border-box;font-family:Inter,sans-serif">
                        </label>
                        <div id="pp-pw-msg" style="display:none;font-size:13px;border-radius:6px;padding:6px 10px"></div>
                        <button id="pp-change-pw" class="btn" style="justify-self:end;padding:.5rem 1.25rem;background:#4f46e5">${t("change_password")}</button>
                    </div>
                </div>

                <!-- Settings card -->
                <div>
                    <div style="font-size:13px;font-weight:700;color:#374151;margin-bottom:10px;
                                text-transform:uppercase;letter-spacing:.05em">${t("transfer_tray")}</div>
                    <label style="font-size:13px;font-weight:600;color:#374151">
                        ${t("auto_dismiss")}
                        <select id="pp-dismiss-delay" style="display:block;width:100%;margin-top:4px;padding:7px 10px;
                            border:1px solid #e2e8f0;border-radius:8px;font-size:14px;font-family:Inter,sans-serif">
                            <option value="0">${t("never_dismiss")}</option>
                            <option value="3000">${t("profile_info_info_modal_message_autoclose_selector_3s")}</option>
                            <option value="5000">${t("profile_info_info_modal_message_autoclose_selector_5s")}</option>
                            <option value="10000">${t("profile_info_info_modal_message_autoclose_selector_10s")}</option>
                            <option value="30000">${t("profile_info_info_modal_message_autoclose_selector_30s")}</option>
                        </select>
                    </label>
                    <label style="display:block;margin-top:12px;font-size:13px;font-weight:600;color:#374151">
                        ${t("conflict_setting")}
                        <select id="pp-upload-conflict" style="display:block;width:100%;margin-top:4px;padding:7px 10px;
                            border:1px solid #e2e8f0;border-radius:8px;font-size:14px;font-family:Inter,sans-serif">
                            <option value="ask">${t("conflict_setting_ask")}</option>
                            <option value="rename">${t("conflict_setting_rename")}</option>
                            <option value="replace">${t("conflict_setting_replace")}</option>
                        </select>
                    </label>
                    <label style="display:block;margin-top:12px;font-size:13px;font-weight:600;color:#374151">
                        ${t("upload_parallel_setting")}
                        <select id="pp-upload-parallel" style="display:block;width:100%;margin-top:4px;padding:7px 10px;
                            border:1px solid #e2e8f0;border-radius:8px;font-size:14px;font-family:Inter,sans-serif">
                            ${[1,2,3,4,5,6].map(d=>`<option value="${d}">${d}</option>`).join("")}
                        </select>
                        <span style="display:block;margin-top:4px;font-size:11px;font-weight:400;color:#94a3b8">${t("upload_parallel_hint")}</span>
                    </label>
                </div>

                <!-- Account info footer -->
                <div id="pp-account-info" style="font-size:12px;color:#94a3b8;padding-bottom:4px">${_loadingHtml("0")}</div>
            </div>
        </div>`,document.body.appendChild(n),n.addEventListener("click",d=>{d.target===n&&window.fdCloseOverlay(n)}),n.querySelector("#pp-close").addEventListener("click",()=>window.fdCloseOverlay(n));function o(d,u,m){const g=n.querySelector("#"+d);g&&(g.textContent=u,g.style.display=u?"block":"none",g.style.background=m?"#fef2f2":"#f0fdf4",g.style.color=m?"#ef4444":"#16a34a")}try{const d=await apiCall("/api/v1/me","GET");if(!n.isConnected)return;const u=d.usage_bytes||0,m=d.quota_bytes||1,g=Math.min(100,u/m*100),b=g>=95?"#ef4444":g>=75?"#f59e0b":"#22c55e",x=k=>k>=1073741824?(k/1073741824).toFixed(2)+" GB":k>=1048576?(k/1048576).toFixed(1)+" MB":(k/1024).toFixed(0)+" KB",w=d.quota_override?` · <span style="color:#6366f1;font-size:11px">${t("quota_pinned")}</span>`:` · <span style="color:#94a3b8;font-size:11px">${t("quota_dynamic")}</span>`;n.querySelector("#pp-quota-card").innerHTML=`
            <div style="display:flex;justify-content:space-between;align-items:baseline;margin-bottom:6px">
                <span style="font-size:13px;font-weight:600;color:#374151">${t("storage_quota")}</span>
                <span style="font-size:13px;color:#475569">${x(u)} <span style="color:#94a3b8">${t("quota_of_word")}</span> ${x(m)}</span>
            </div>
            <div style="background:#e2e8f0;border-radius:6px;height:8px;overflow:hidden;margin-bottom:6px">
                <div style="height:100%;border-radius:6px;background:${b};width:${g.toFixed(1)}%;transition:width .4s"></div>
            </div>
            <div style="display:flex;justify-content:space-between;align-items:center">
                <span style="font-size:12px;color:#64748b">${t("profile_info_quota_space",{pct:g.toFixed(1),free:x(m-u),pin:w})}</span>
                ${g>=95?`<span style="font-size:12px;color:#ef4444;font-weight:600">${t("profile_info_quota_space_warning")}</span>`:""}
            </div>
            <div style="font-size:11px;color:#94a3b8;margin-top:6px;text-align:right">${t("profile_info_quota_space_analyzer_hinter")}</div>`;const y=n.querySelector("#pp-quota-card");y.style.cursor="pointer",y.title=t("pp_open_space_analyzer"),y.addEventListener("click",()=>{window.fdCloseOverlay(n),openSpaceAnalyzer()}),n.querySelector("#pp-nickname").value=d.nickname||"",n.querySelector("#pp-email").value=d.email||"",d.id&&localStorage.setItem("fluxdrop_user_id",String(d.id)),n.querySelector("#pp-account-info").innerHTML=`ID ${d.id} ${t("profile_info_username")} <strong>${escapeHtml(d.username)}</strong> ${t("profile_info_join_time")} ${(d.created_at||"").slice(0,10)}`+(d.is_admin?` · <span style="color:#92400e;background:#fef3c7;padding:1px 6px;border-radius:999px;font-weight:600">${t("profile_info_admin_badge")}</span>`:"")}catch(d){if(!n.isConnected)return;n.querySelector("#pp-quota-card").innerHTML=`<div style="color:#ef4444;font-size:13px">${t("pp_load_failed")}: ${escapeHtml(d.message)}</div>`,n.querySelector("#pp-account-info").innerHTML=""}n.querySelector("#pp-save-profile").addEventListener("click",async()=>{const d=n.querySelector("#pp-save-profile"),u=n.querySelector("#pp-nickname").value.trim(),m=n.querySelector("#pp-email").value.trim();if(!u&&!m){o("pp-profile-msg",t("pp_nothing_to_save"),!0);return}o("pp-profile-msg","",!1),d.disabled=!0,d.textContent=t("pp_saving");try{await apiCall("/api/v1/me","PATCH",{nickname:u,email:m}),o("pp-profile-msg",t("pp_saved"),!1)}catch(g){if(!n.isConnected)return;o("pp-profile-msg",g.message,!0)}finally{n.isConnected&&(d.disabled=!1,d.textContent=t("save_changes"))}});function i(){_bumpAvatarVersion();const d=localStorage.getItem("fluxdrop_user_id")||"0",u=_avatarUrl(d),m=n.querySelector("#pp-avatar-img"),g=n.querySelector("#pp-avatar-fallback"),b=document.getElementById("header-avatar"),x=document.getElementById("header-avatar-fallback");m&&(m.style.display="block",g&&(g.style.display="none"),m.onerror=()=>{m.style.display="none",g&&(g.style.display="flex")},m.src=u),b&&(b.style.display="block",x&&(x.style.display="none"),b.onerror=()=>{b.style.display="none",x&&(x.style.display="flex")},b.src=u)}const c=n.querySelector("#pp-avatar-file"),s=n.querySelector("#pp-avatar-msg");async function a(d){s.textContent=t("uploading"),s.style.color="#64748b";const u=new FormData;u.append("avatar",d,"avatar.jpg");try{const m=await fetchWithFallback(`${API_BASE_URL}/api/v1/me/avatar`,{method:"POST",headers:authToken?{Authorization:`Bearer ${authToken}`}:{},body:u}),g=await m.json();if(!m.ok)throw new Error(g.error||`HTTP ${m.status}`);s.textContent="✓ "+t("pp_avatar_saved",{mime:g.mime,kb:Math.round(g.size_bytes/1024)}),s.style.color="#16a34a",i()}catch(m){s.textContent="⚠ "+m.message,s.style.color="#ef4444"}}c&&c.addEventListener("change",function(){const d=this.files&&this.files[0];if(d){if(!d.type.startsWith("image/")){s.textContent="⚠ "+t("pp_avatar_not_image"),s.style.color="#ef4444";return}this.value="",_showAvatarEditor(d,u=>a(u))}});const l=n.querySelector("#pp-avatar-remove");l&&l.addEventListener("click",async()=>{s.textContent=t("pp_avatar_removing"),s.style.color="#64748b";try{const d=await fetchWithFallback(`${API_BASE_URL}/api/v1/me/avatar`,{method:"DELETE",headers:authToken?{Authorization:`Bearer ${authToken}`}:{}});if(!d.ok)throw new Error(`HTTP ${d.status}`);s.textContent=t("pp_avatar_removed"),s.style.color="#64748b",i()}catch(d){s.textContent="⚠ "+d.message,s.style.color="#ef4444"}}),n.querySelector("#pp-change-pw").addEventListener("click",async()=>{const d=n.querySelector("#pp-change-pw"),u=n.querySelector("#pp-cur-pw").value,m=n.querySelector("#pp-new-pw").value,g=n.querySelector("#pp-confirm-pw").value;if(!u||!m||!g){o("pp-pw-msg",t("pp_pw_all_required"),!0);return}if(m!==g){o("pp-pw-msg",t("pp_pw_mismatch"),!0);return}if(m.length<8){o("pp-pw-msg",t("pp_pw_too_short",{n:8}),!0);return}o("pp-pw-msg","",!1),d.disabled=!0,d.textContent=t("pp_pw_changing");try{const b=await apiCall("/api/v1/me/password","PATCH",{current_password:u,new_password:m});o("pp-pw-msg",t("pp_pw_changed"),!1),n.querySelector("#pp-cur-pw").value="",n.querySelector("#pp-new-pw").value="",n.querySelector("#pp-confirm-pw").value=""}catch(b){if(!n.isConnected)return;o("pp-pw-msg",b.message,!0)}finally{n.isConnected&&(d.disabled=!1,d.textContent=t("change_password"))}});const r=n.querySelector("#pp-dismiss-delay");r&&(r.value=localStorage.getItem("fluxdrop_tray_dismiss_ms")||"0",r.addEventListener("change",()=>{localStorage.setItem("fluxdrop_tray_dismiss_ms",r.value)}));const p=n.querySelector("#pp-upload-parallel");p&&(p.value=String(_uploadParallel()),p.addEventListener("change",()=>{try{localStorage.setItem("fluxdrop_upload_parallel",p.value)}catch{}}));const f=n.querySelector("#pp-upload-conflict");f&&(f.value=_uploadConflictPref(),f.addEventListener("change",()=>{localStorage.setItem(_CONFLICT_PREF_KEY,f.value)}))}async function openAdminPanel(){const e=document.getElementById("admin-panel-overlay");if(e){e.remove();return}const n=document.createElement("div");n.className="modal-overlay",n.id="admin-panel-overlay",n.style.zIndex="9000",n.innerHTML=`
        <div style="background:white;border-radius:16px;width:95vw;max-width:860px;
                    max-height:88vh;display:flex;flex-direction:column;overflow:hidden;
                    box-shadow:0 20px 60px rgba(0,0,0,0.3)">
            <div style="background:linear-gradient(135deg,#1e293b,#334155);padding:18px 24px;
                        display:flex;align-items:center;justify-content:space-between;flex-shrink:0">
                <div>
                    <div style="color:white;font-weight:700;font-size:18px">${t("menu_account_info_admin_panel")}</div>
                    <div style="color:rgba(255,255,255,.55);font-size:12px;margin-top:2px">${t("admin_panel_info")}</div>
                </div>
                <button id="ap-close" style="background:rgba(255,255,255,.15);border:none;border-radius:50%;
                    width:32px;height:32px;color:white;font-size:18px;cursor:pointer;
                    display:flex;align-items:center;justify-content:center">✕</button>
            </div>
            <div id="ap-tabs" style="display:flex;gap:4px;padding:8px 24px 0;background:#f8fafc;flex-shrink:0">
                <button class="ap-tab" data-tab="users">${t("admin_tab_users")}</button>
                <button class="ap-tab" data-tab="reports">${t("admin_tab_reports")} <span id="ap-reports-badge"></span></button>
            </div>
            <div id="ap-stats" style="background:#f8fafc;border-bottom:1px solid #e2e8f0;
                padding:10px 24px;display:flex;gap:24px;flex-shrink:0;flex-wrap:wrap"></div>
            <div style="overflow-y:auto;flex:1;padding:16px 24px">
                <div id="ap-body">
                    <div style="display:flex;align-items:center;gap:12px;padding:24px 0;color:#64748b;font-size:14px">
                        <span style="display:inline-block;width:22px;height:22px;border:3px solid #e2e8f0;
                                     border-top-color:#3b82f6;border-radius:50%;
                                     animation:fd-spin 0.8s linear infinite;flex-shrink:0"></span>
                        ${t("admin_panel_loading")}
                    </div>
                </div>
            </div>
        </div>`,document.body.appendChild(n),n.addEventListener("click",o=>{o.target===n&&window.fdCloseOverlay(n)}),document.getElementById("ap-close").addEventListener("click",()=>window.fdCloseOverlay(n)),_apInjectStyle(),n.querySelectorAll(".ap-tab").forEach(o=>{o.addEventListener("click",()=>_apShowTab(o.dataset.tab))}),_apRefreshReportsBadge(),await _apShowTab("users")}async function _apShowTab(e){document.querySelectorAll("#ap-tabs .ap-tab").forEach(o=>o.classList.toggle("ap-tab-active",o.dataset.tab===e));const n=document.getElementById("ap-body");n&&(n.innerHTML=`<div style="padding:24px 0;color:#64748b;font-size:14px">${t("loading")}</div>`),e==="reports"?await _apLoadReports():await _apLoadUsers()}async function _apRefreshReportsBadge(){try{const e=await apiCall("/api/v1/admin/reports?status=open","GET"),n=document.getElementById("ap-reports-badge");n&&(n.innerHTML=e.open_count?`<span class="ap-badge" style="background:#fee2e2;color:#b91c1c">${e.open_count}</span>`:"")}catch{}}function _apInjectStyle(){if(document.getElementById("ap-style"))return;const e=document.createElement("style");e.id="ap-style",e.textContent=`
        .ap-row{display:grid;grid-template-columns:1fr 90px 140px 100px;gap:12px;
            align-items:center;padding:10px 12px;border-radius:8px;transition:background .12s}
        .ap-row:hover{background:#f8fafc}
        .ap-row+.ap-row{border-top:1px solid #f1f5f9}
        .ap-bar-wrap{background:#e2e8f0;border-radius:4px;height:6px;overflow:hidden}
        .ap-bar-fill{height:100%;border-radius:4px;transition:width .3s}
        .ap-badge{display:inline-block;padding:2px 7px;border-radius:999px;font-size:11px;font-weight:600}
        .ap-btn{border:none;border-radius:6px;padding:4px 10px;font-size:12px;
            font-weight:600;cursor:pointer;transition:opacity .15s}
        .ap-btn:hover{opacity:.85}
        .ap-tab{border:none;background:none;padding:8px 14px;font-size:13px;font-weight:600;
            color:#64748b;cursor:pointer;border-radius:8px 8px 0 0;font-family:inherit}
        .ap-tab-active{background:white;color:#1e293b;box-shadow:0 -1px 0 #e2e8f0}
        .ap-rep{border:1px solid #e2e8f0;border-radius:10px;padding:12px 14px;margin-bottom:10px}
        .ap-rep-closed{opacity:.7}
        .ap-rep-meta{font-size:12px;color:#64748b;margin-top:4px;line-height:1.6}
        .ap-rep-msg{white-space:pre-wrap;font-size:13px;background:#f8fafc;border-radius:6px;
            padding:8px 10px;margin-top:8px;color:#334155;max-height:160px;overflow:auto}
        .ap-rep-actions{display:flex;gap:6px;flex-wrap:wrap;margin-top:10px}
    `,document.head.appendChild(e)}let _apUsagePollTimer=null;async function _apLoadUsers(){const e=document.getElementById("ap-body"),n=document.getElementById("ap-stats");if(!e)return;const o=e.parentElement,i=o?o.scrollTop:0;try{const s=(await apiCall("/api/v1/admin/users","GET")).users||[],a=s.reduce((r,p)=>r+(p.usage_bytes||0),0),l=s.filter(r=>r.is_admin).length;if(n&&(n.innerHTML=[`<span style="font-size:13px;color:#475569"><strong style="color:#1e293b">${s.length}</strong> ${t("admin_panel_user_count")}</span>`,`<span style="font-size:13px;color:#475569"><strong style="color:#1e293b">${l}</strong> ${t("admin_panel_admin_count")}</span>`,`<span style="font-size:13px;color:#475569">${t("admin_panel_used")} <strong style="color:#1e293b">${_apFmtBytes(a)}</strong></span>`].join('<span style="color:#cbd5e1;margin:0 4px">|</span>')),s.length===0){e.innerHTML=`<p style="color:#64748b;font-size:14px;padding:20px 0">${t("admin_panel_no_users")}</p>`;return}_apInjectStyle(),e.innerHTML=`
            <div class="ap-row" style="font-size:12px;font-weight:700;color:#94a3b8;
                border-bottom:2px solid #e2e8f0;border-radius:0;padding-bottom:6px">
                <span>${t("admin_col_user")}</span><span>${t("admin_col_usage")}</span><span>${t("admin_col_quota")}</span>
                <span style="text-align:right">${t("fluxdrop_file_manager_actions")}</span>
            </div>`+s.map(r=>_apRenderRow(r)).join(""),o&&(o.scrollTop=i),e.querySelectorAll(".ap-edit-btn").forEach(r=>{r.addEventListener("click",()=>_apOpenEditModal(+r.dataset.id,s))}),e.querySelectorAll(".ap-del-btn").forEach(r=>{r.addEventListener("click",()=>_apDeleteUser(+r.dataset.id,r.dataset.name))}),clearTimeout(_apUsagePollTimer),s.some(r=>r.usage_bytes==null)&&(_apUsagePollTimer=setTimeout(()=>{const r=document.querySelector("#ap-tabs .ap-tab-active");r&&r.dataset.tab==="users"&&_apLoadUsers()},4e3))}catch(c){const s=document.getElementById("ap-body");c.message!=="SESSION_EXPIRED"&&s&&(s.innerHTML=`<p style="color:#ef4444;font-size:14px;padding:20px 0">${t("admin_panel_load_failed",{err:escapeHtml(c.message)})}</p>`)}}let _apReportsFilter="open";async function _apLoadReports(){const e=document.getElementById("ap-body"),n=document.getElementById("ap-stats");if(e)try{const i=await apiCall("/api/v1/admin/reports"+(_apReportsFilter==="open"?"?status=open":""),"GET"),c=i.reports||[];n&&(n.innerHTML=`
            <span style="font-size:13px;color:#475569"><strong style="color:#1e293b">${i.open_count}</strong> ${t("admin_reports_open_count")}</span>
            <label style="font-size:13px;color:#475569;margin-left:auto;display:flex;align-items:center;gap:6px">
                ${t("admin_reports_show")}
                <select id="ap-rep-filter" style="padding:3px 6px;border:1px solid #e2e8f0;border-radius:6px;font-size:13px">
                    <option value="open" ${_apReportsFilter==="open"?"selected":""}>${t("admin_reports_filter_open")}</option>
                    <option value="all" ${_apReportsFilter==="all"?"selected":""}>${t("admin_reports_filter_all")}</option>
                </select>
            </label>`),document.getElementById("ap-rep-filter")?.addEventListener("change",a=>{_apReportsFilter=a.target.value,_apLoadReports()});const s=document.getElementById("ap-reports-badge");if(s&&(s.innerHTML=i.open_count?`<span class="ap-badge" style="background:#fee2e2;color:#b91c1c">${i.open_count}</span>`:""),!c.length){e.innerHTML=`<p style="color:#64748b;font-size:14px;padding:20px 0">${t("admin_reports_none")}</p>`;return}_apReportInfo=Object.fromEntries(c.map(a=>[a.id,a])),e.innerHTML=c.map(_apRenderReport).join(""),e.querySelectorAll(".ap-rep-act").forEach(a=>{a.addEventListener("click",()=>_apReportAction(+a.dataset.id,a.dataset.action))})}catch(o){o.message!=="SESSION_EXPIRED"&&(e.innerHTML=`<p style="color:#ef4444;font-size:14px;padding:20px 0">${t("admin_panel_load_failed",{err:escapeHtml(o.message)})}</p>`)}}function _apRenderReport(e){const n={open:"background:#fee2e2;color:#b91c1c",action_taken:"background:#dcfce7;color:#166534",dismissed:"background:#f1f5f9;color:#475569"}[e.status]||"",o=e.share_token?t("admin_reports_kind_share"):e.cdn_path?t("admin_reports_kind_cdn"):t("admin_reports_kind_unknown"),i=e.reporter_username?escapeHtml(e.reporter_username)+(e.reporter_email?` · ${escapeHtml(e.reporter_email)}`:""):e.reporter_email?escapeHtml(e.reporter_email):t("admin_reports_anonymous"),c=/^https?:\/\//i.test(e.target_url)?escapeHtmlAttr(e.target_url):"",s=(l,r,p)=>`<button class="ap-btn ap-rep-act" data-id="${e.id}" data-action="${l}" style="background:${p};color:white">${r}</button>`;let a="";return e.status==="open"?(e.share_token&&e.share_active&&(a+=s("disable_link",t("admin_reports_disable_link"),"#ef4444")),e.cdn_file_exists&&(a+=s("delete_file",t("admin_reports_delete_file"),"#ef4444")),a+=s("resolve",t("admin_reports_resolve"),"#16a34a"),a+=s("dismiss",t("admin_reports_dismiss"),"#64748b")):a+=s("reopen",t("admin_reports_reopen"),"#64748b"),e.share_disabled&&(a+=s("restore_link",t("admin_reports_restore_link"),"#0369a1")),`<div class="ap-rep ${e.status==="open"?"":"ap-rep-closed"}">
        <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">
            <strong style="font-size:14px">#${e.id}</strong>
            <span class="ap-badge" style="${n}">${t("admin_reports_status_"+e.status)}</span>
            <span class="ap-badge" style="background:#fef3c7;color:#92400e">${t("report_reason_"+e.reason)}</span>
            <span style="font-size:12px;color:#94a3b8;margin-left:auto">${escapeHtml(String(e.created_at||""))} UTC</span>
        </div>
        <div class="ap-rep-meta" data-fd-notranslate>
            ${o}: ${c?`<a href="${c}" target="_blank" rel="noopener noreferrer" style="color:#3b82f6;word-break:break-all">${escapeHtml(e.target_url)}</a>`:escapeHtml(e.target_url)}
            ${e.share_disabled?` <em>(${t("admin_reports_link_disabled")})</em>`:e.share_token&&!e.share_active?` <em>(${t("admin_reports_link_gone")})</em>`:""}<br>
            ${t("admin_reports_owner")}: ${e.owner_username?escapeHtml(e.owner_username):"—"}
            · ${t("admin_reports_reporter")}: ${i}
            ${e.resolution_note?`<br>${t("admin_reports_note")}: ${escapeHtml(_apNoteText(e.resolution_note))}`:""}
        </div>
        ${e.message?`<div class="ap-rep-msg" data-fd-notranslate>${escapeHtml(e.message)}</div>`:""}
        <div class="ap-rep-actions">${a}</div>
    </div>`}let _apReportInfo={};async function _apReportAction(e,n){const o=_apReportInfo[e]||{};let i={action:n};const c=["disable_link","restore_link","delete_file","resolve","dismiss"].includes(n);if(["disable_link","restore_link","delete_file"].includes(n)||c&&o.reporter_contact){const a=await _apActionDialog(e,n,o);if(a===null)return;i={...i,...a}}try{await apiCall(`/api/v1/admin/reports/${e}`,"POST",i),showToast(t("admin_reports_done")),await _apLoadReports()}catch(a){a.message!=="SESSION_EXPIRED"&&showMessage(t("update_failed"),a.message)}}function _apNoteText(e){const n={"Share link disabled":"admin_reports_log_disabled","Share link restored":"admin_reports_log_restored","File deleted":"admin_reports_log_deleted"};return String(e).split("; ").map(o=>{if(n[o])return t(n[o]);const i=/^Closed with report #(\d+)$/.exec(o);return i?t("admin_reports_log_closed_with",{id:i[1]}):o}).join(" → ")}function _apActionDialog(e,n,o){const i=n==="disable_link"||n==="restore_link",c={disable_link:{title:t("admin_reports_owner_note_title",{id:e}),body:t("admin_reports_confirm_body"),label:t("admin_reports_owner_note_label"),ok:t("admin_reports_disable_link"),color:"#dc2626"},restore_link:{title:t("admin_reports_confirm_restore",{id:e}),body:t("admin_reports_confirm_restore_body"),label:t("admin_reports_restore_note_label"),ok:t("admin_reports_restore_link"),color:"#0369a1"},delete_file:{title:t("admin_reports_confirm_delete",{id:e}),body:t("admin_reports_confirm_body"),ok:t("admin_reports_delete_file"),color:"#dc2626"},resolve:{title:t("admin_reports_confirm_resolve",{id:e}),ok:t("admin_reports_resolve"),color:"#16a34a"},dismiss:{title:t("admin_reports_confirm_dismiss",{id:e}),ok:t("admin_reports_dismiss"),color:"#64748b"}}[n],s=o.owner_lang||"en",a=!!o.reporter_contact;return new Promise(l=>{const r=document.createElement("div");r.className="modal-overlay",r.style.zIndex="9100",r.innerHTML=`
            <div class="modal-content" style="max-width:440px">
                <h3 style="font-size:1.1rem;font-weight:700;margin-bottom:.5rem"></h3>
                <p class="ap-dlg-body" style="color:#64748b;font-size:13px;line-height:1.5;margin-bottom:.75rem"></p>
                ${i?`
                <label for="ap-own-note" style="display:block;font-size:13px;color:#475569;margin-bottom:6px"></label>
                <div id="ap-own-lang" style="font-size:12px;color:#92400e;background:#fef3c7;border-radius:6px;padding:5px 8px;margin-bottom:6px"></div>
                <textarea id="ap-own-note" maxlength="1000" rows="4"
                    style="width:100%;padding:8px 10px;border:1px solid #cbd5e1;border-radius:8px;font-size:14px;box-sizing:border-box;resize:vertical"></textarea>`:""}
                ${a?`
                <label style="display:flex;gap:8px;align-items:flex-start;font-size:13px;color:#475569;margin-top:10px;cursor:pointer">
                    <input type="checkbox" id="ap-notify-rep" checked style="margin-top:2px">
                    <span id="ap-notify-rep-lbl"></span>
                </label>`:""}
                <div style="display:flex;gap:8px;justify-content:flex-end;margin-top:12px">
                    <button id="ap-own-cancel" class="btn" style="background:#6b7280"></button>
                    <button id="ap-own-ok" class="btn"></button>
                </div>
            </div>`,r.querySelector("h3").textContent=c.title;const p=r.querySelector(".ap-dlg-body");c.body?p.textContent=c.body:p.remove();const f=r.querySelector("#ap-own-note");if(f){r.querySelector('label[for="ap-own-note"]').textContent=c.label;const g=window.FDi18n?.label?window.FDi18n.label(s):s;r.querySelector("#ap-own-lang").textContent=t("admin_reports_owner_note_lang",{lang:g}),f.lang=s}a&&(r.querySelector("#ap-notify-rep-lbl").textContent=t("admin_reports_notify_reporter")),r.querySelector("#ap-own-cancel").textContent=t("cancel");const d=r.querySelector("#ap-own-ok");d.textContent=c.ok,d.style.background=c.color,document.body.appendChild(r);let u=!1;const m=g=>{u||(u=!0,window.fdCloseOverlay(r),l(g))};d.addEventListener("click",()=>{const g={};f&&(g.owner_note=f.value.trim()),a&&(g.notify_reporter=r.querySelector("#ap-notify-rep").checked),m(g)}),r.querySelector("#ap-own-cancel").addEventListener("click",()=>m(null)),r.addEventListener("click",g=>{g.target===r&&m(null)}),r.addEventListener("keydown",g=>{g.key==="Escape"&&m(null)}),(f||d).focus()})}function _apFmtBytes(e){return e>=1073741824?(e/1073741824).toFixed(1)+" GB":e>=1048576?(e/1048576).toFixed(1)+" MB":e>=1024?(e/1024).toFixed(0)+" KB":e+" B"}function _apRenderRow(e){const n=e.usage_bytes==null,o=!n&&e.quota_bytes>0?Math.min(100,e.usage_bytes/e.quota_bytes*100):0,i=o>=95?"#ef4444":o>=75?"#f59e0b":"#22c55e";return`<div class="ap-row">
        <div>
            <div style="font-size:14px;font-weight:600;color:#1e293b">${e.is_admin?`<span class="ap-badge" style="background:#fef3c7;color:#92400e">${t("profile_info_admin_badge")}</span> `:""}${escapeHtml(e.username)}</div>
            <div style="font-size:11px;color:#94a3b8;margin-top:1px">${escapeHtml(e.nickname||"")} · ${escapeHtml(e.email||"")}</div>
            <div style="font-size:11px;color:#cbd5e1;margin-top:1px">${t("admin_row_id_joined",{id:e.id,date:(e.created_at||"").slice(0,10)})}</div>
        </div>
        <div>
            <div style="font-size:12px;color:#475569;margin-bottom:3px">${n?t("admin_usage_calculating"):_apFmtBytes(e.usage_bytes)}</div>
            <div class="ap-bar-wrap"><div class="ap-bar-fill" style="width:${o.toFixed(1)}%;background:${i}"></div></div>
            <div style="font-size:10px;color:#94a3b8;margin-top:2px">${n?"…":o.toFixed(0)+"%"}</div>
        </div>
        <div>
            <div style="font-size:12px;color:#475569">${_apFmtBytes(e.quota_bytes||0)}</div>
            ${e.quota_override?`<div style="font-size:10px;color:#6366f1;margin-top:1px">${t("admin_panel_pinned_badge")}</div>`:`<div style="font-size:10px;color:#94a3b8;margin-top:1px">${t("admin_panel_dynamic_quota")}</div>`}
        </div>
        <div style="display:flex;gap:5px;justify-content:flex-end">
            <button class="ap-btn ap-edit-btn" data-id="${e.id}"
                style="background:#2563eb;color:white">${t("admin_panel_edit_button")}</button>
            <button class="ap-btn ap-del-btn" data-id="${e.id}" data-name="${escapeHtmlAttr(e.username)}"
                style="background:#dc2626;color:white">${t("admin_panel_delete_button")}</button>
        </div>
    </div>`}function _apOpenEditModal(e,n){const o=n.find(s=>s.id===e);if(!o)return;const i=document.getElementById("ap-edit-overlay");i&&i.remove();const c=document.createElement("div");c.className="modal-overlay",c.id="ap-edit-overlay",c.style.zIndex="9500",c.innerHTML=`
        <div style="background:white;border-radius:14px;width:95vw;max-width:460px;
                    overflow:hidden;box-shadow:0 20px 60px rgba(0,0,0,0.35)">
            <div style="background:linear-gradient(135deg,#3b82f6,#6366f1);padding:16px 20px;
                        display:flex;align-items:center;justify-content:space-between">
                <div style="color:white;font-weight:700;font-size:16px">${t("admin_edit_title",{name:escapeHtml(o.username)})}</div>
                <button id="ap-edit-close" style="background:rgba(255,255,255,.2);border:none;border-radius:50%;
                    width:28px;height:28px;color:white;font-size:16px;cursor:pointer;
                    display:flex;align-items:center;justify-content:center">✕</button>
            </div>
            <div style="padding:20px;display:grid;gap:12px">
                <label style="font-size:13px;font-weight:600;color:#374151">${t("username_login")}
                    <input id="ape-username" type="text" value="${escapeHtmlAttr(o.username)}"
                        style="display:block;width:100%;margin-top:4px;padding:7px 10px;
                               border:1px solid #e2e8f0;border-radius:8px;font-size:14px;
                               box-sizing:border-box;font-family:Inter,sans-serif">
                </label>
                <label style="font-size:13px;font-weight:600;color:#374151">${t("admin_edit_nickname")}
                    <input id="ape-nickname" type="text" value="${escapeHtmlAttr(o.nickname||"")}"
                        style="display:block;width:100%;margin-top:4px;padding:7px 10px;
                               border:1px solid #e2e8f0;border-radius:8px;font-size:14px;
                               box-sizing:border-box;font-family:Inter,sans-serif">
                </label>
                <label style="font-size:13px;font-weight:600;color:#374151">${t("email")}
                    <input id="ape-email" type="email" value="${escapeHtmlAttr(o.email||"")}"
                        style="display:block;width:100%;margin-top:4px;padding:7px 10px;
                               border:1px solid #e2e8f0;border-radius:8px;font-size:14px;
                               box-sizing:border-box;font-family:Inter,sans-serif">
                </label>
                <div style="display:grid;grid-template-columns:1fr 1fr;gap:12px">
                    <label style="font-size:13px;font-weight:600;color:#374151">${t("admin_edit_quota_gb")}
                        <input id="ape-quota" type="number" min="1" step="1"
                            value="${Math.round((o.quota_bytes||0)/1024**3)}"
                            style="display:block;width:100%;margin-top:4px;padding:7px 10px;
                                   border:1px solid #e2e8f0;border-radius:8px;font-size:14px;
                                   box-sizing:border-box;font-family:Inter,sans-serif">
                    </label>
                    <label style="font-size:13px;font-weight:600;color:#374151;display:flex;flex-direction:column">
                        <span>${t("admin_edit_flags")}</span>
                        <span style="display:flex;flex-direction:column;gap:6px;margin-top:8px">
                            <label style="display:flex;align-items:center;gap:7px;font-weight:400;cursor:pointer">
                                <input type="checkbox" id="ape-is-admin" ${o.is_admin?"checked":""}> ${t("admin_edit_flag_admin")}
                            </label>
                            <label style="display:flex;align-items:center;gap:7px;font-weight:400;cursor:pointer">
                                <input type="checkbox" id="ape-quota-override" ${o.quota_override?"checked":""}> ${t("admin_edit_flag_pin_quota")}
                            </label>
                            <label style="display:flex;align-items:center;gap:7px;font-weight:400;cursor:pointer"
                                   title="${escapeHtmlAttr(t("admin_edit_flag_publish_hint"))}">
                                <input type="checkbox" id="ape-can-publish" ${o.can_publish?"checked":""}> ${t("admin_edit_flag_publish")}
                            </label>
                        </span>
                    </label>
                </div>
                <div id="ape-error" style="display:none;color:#ef4444;font-size:13px;
                    background:#fef2f2;border-radius:6px;padding:6px 10px"></div>
            </div>
            <div style="padding:12px 20px 18px;display:flex;gap:8px;justify-content:flex-end;
                        border-top:1px solid #f1f5f9">
                <button id="ape-cancel" class="btn" style="background:#e2e8f0;color:#1e293b">${t("cancel")}</button>
                <button id="ape-save" class="btn" style="background:#2563eb;min-width:80px">${t("admin_edit_save")}</button>
            </div>
        </div>`,document.body.appendChild(c),c.addEventListener("click",s=>{s.target===c&&window.fdCloseOverlay(c)}),c.querySelector("#ap-edit-close").addEventListener("click",()=>window.fdCloseOverlay(c)),c.querySelector("#ape-cancel").addEventListener("click",()=>window.fdCloseOverlay(c)),c.querySelector("#ape-save").addEventListener("click",async()=>{if(!c.isConnected)return;const s=c.querySelector("#ape-save"),a=c.querySelector("#ape-error"),l=parseFloat(c.querySelector("#ape-quota").value);if(isNaN(l)||l<1){a.textContent=t("admin_edit_quota_min_err"),a.style.display="block";return}a.style.display="none",s.disabled=!0,s.textContent=t("admin_edit_saving");try{await apiCall(`/api/v1/admin/users/${e}`,"PATCH",{username:c.querySelector("#ape-username").value.trim(),nickname:c.querySelector("#ape-nickname").value.trim(),email:c.querySelector("#ape-email").value.trim(),quota_bytes:Math.round(l*1024**3),is_admin:c.querySelector("#ape-is-admin").checked?1:0,quota_override:c.querySelector("#ape-quota-override").checked?1:0,can_publish:c.querySelector("#ape-can-publish").checked?1:0}),window.fdCloseOverlay(c),await _apLoadUsers()}catch(r){if(!c.isConnected)return;s.disabled=!1,s.textContent=t("admin_edit_save"),r.message!=="SESSION_EXPIRED"&&(a.textContent=r.message,a.style.display="block")}})}async function _apDeleteUser(e,n){const o=t("admin_delete_confirm",{name:n}),[i,...c]=o.split(`

`);if(await showConfirmModal({title:i,message:c.join(`

`)}))try{await apiCall(`/api/v1/admin/users/${e}`,"DELETE"),await _apLoadUsers()}catch(a){a.message!=="SESSION_EXPIRED"&&showMessage(t("admin_delete_failed"),a.message)}}async function _fetchCanPublish(){if(_canPublish!==null)return _canPublish;try{_canPublish=!!(await apiCall("/api/v1/me","GET",null,!0)).can_publish}catch{return isAdmin}return _canPublish}async function openShareDialog(e,n){const o=await _fetchCanPublish(),i=e.split("/").pop()||e,c=document.createElement("div");c.className="modal-overlay",c.id="share-dialog-overlay",c.innerHTML=`
        <div class="modal-content" style="max-width:500px">
            <h3 style="font-size:18px;font-weight:700;margin-bottom:4px">${t("share_dlg_title",{name:escapeHtml(i)})}</h3>
            <p style="font-size:13px;color:#64748b;margin-bottom:16px">${n?t("share_dlg_kind_folder"):t("share_dlg_kind_file")}: <code style="background:#f1f5f9;padding:1px 5px;border-radius:4px;word-break:break-all">${escapeHtml(e)}</code></p>

            <div style="display:grid;gap:10px;margin-bottom:18px">
                <label style="display:flex;align-items:center;gap:10px;cursor:pointer">
                    <input type="checkbox" id="sh-require-account" style="width:16px;height:16px">
                    <span style="font-size:14px">${t("share_dlg_require_account")}</span>
                </label>
                <label style="display:flex;align-items:center;gap:10px;cursor:pointer">
                    <input type="checkbox" id="sh-stats" checked style="width:16px;height:16px">
                    <span style="font-size:14px">${t("share_dlg_track_stats")}</span>
                </label>

                <div style="display:flex;align-items:center;gap:10px">
                    <span id="sh-expiry-label" style="font-size:14px;font-weight:600;white-space:nowrap">${t("share_dlg_expires_label")}</span>
                    <select id="sh-expiry-preset" aria-labelledby="sh-expiry-label" style="flex:1;padding:6px 10px;border:1px solid #e2e8f0;border-radius:8px;font-size:13px;background:white">
                        <option value="">${t("share_dlg_exp_never")}</option>
                        <option value="1">${t("share_dlg_exp_1d")}</option>
                        <option value="7">${t("share_dlg_exp_7d")}</option>
                        <option value="30">${t("share_dlg_exp_30d")}</option>
                        <option value="90">${t("share_dlg_exp_90d")}</option>
                        <option value="custom">${t("share_dlg_exp_custom")}</option>
                    </select>
                    <input type="datetime-local" id="sh-expiry-custom" aria-labelledby="sh-expiry-label"
                        style="display:none;padding:6px 10px;border:1px solid #e2e8f0;border-radius:8px;font-size:13px"
                        min="${_localDateTimeValue(new Date)}">
                </div>

                <hr style="border:none;border-top:1px solid #e2e8f0;margin:2px 0">
                <label style="display:flex;align-items:center;gap:10px;cursor:pointer">
                    <input type="checkbox" id="sh-allow-preview" style="width:16px;height:16px">
                    <span style="font-size:14px">${t("share_dlg_allow_preview")}</span>
                </label>
                ${n?"":`<label style="display:flex;align-items:center;gap:10px;cursor:pointer">
                    <input type="checkbox" id="sh-cdn-embed" style="width:16px;height:16px" ${o?"":"disabled"}>
                    <span style="font-size:14px">${t("share_dlg_allow_cdn")}</span>
                </label>`}

                ${n?`
                <hr style="border:none;border-top:1px solid #e2e8f0;margin:2px 0">
                <label style="display:flex;align-items:center;gap:10px">
                    <span style="font-size:14px;font-weight:600;white-space:nowrap">${t("share_dlg_upload_who")}</span>
                    <select id="sh-upload-policy" style="flex:1;padding:6px 10px;border:1px solid #e2e8f0;border-radius:8px;font-size:13px;background:white">
                        <option value="none">${t("share_dlg_upload_none")}</option>
                        <option value="anon" ${o?"":"disabled"}>${t("share_dlg_upload_anon")}</option>
                        <option value="auth">${t("share_dlg_upload_auth")}</option>
                    </select>
                </label>`:""}
                ${o?"":`<div style="font-size:12px;color:#94a3b8">${escapeHtml(t("share_publish_locked"))}</div>`}
            </div>

            <div id="sh-result" style="display:none;background:#f0fdf4;border:1px solid #86efac;border-radius:8px;padding:12px;margin-bottom:14px">
                <div style="font-size:12px;color:#166534;margin-bottom:6px;font-weight:600">${t("share_dlg_link_created")}</div>
                <div style="display:flex;gap:6px">
                    <input id="sh-link-box" type="text" readonly aria-label="Link" style="flex:1;font-size:12px;padding:6px;border:1px solid #ccc;border-radius:6px;background:white;color:#1e293b">
                    <button id="sh-copy-btn" style="background:#15803d;color:white;border:none;border-radius:6px;padding:6px 12px;cursor:pointer;font-size:12px">${t("share_dlg_copy")}</button>
                </div>
            </div>

            <div style="display:flex;gap:8px;justify-content:flex-end">
                <button id="sh-cancel-btn" class="btn" style="background:#e2e8f0;color:#1e293b">${t("cancel")}</button>
                <button id="sh-create-btn" class="btn" style="background:#7c3aed">${t("share_dlg_create")}</button>
            </div>
        </div>`,document.body.appendChild(c);const s=document.getElementById("sh-expiry-preset"),a=document.getElementById("sh-expiry-custom");s.addEventListener("change",()=>{a.style.display=s.value==="custom"?"block":"none"});function l(){const g=s.value;if(!g)return null;if(g==="custom")return a.value?new Date(a.value).toISOString():null;const b=new Date;return b.setDate(b.getDate()+parseInt(g)),b.toISOString()}const r=c.querySelector("#sh-cancel-btn"),p=c.querySelector("#sh-create-btn"),f=c.querySelector("#sh-result"),d=c.querySelector("#sh-link-box"),u=c.querySelector("#sh-copy-btn");r.addEventListener("click",()=>window.fdCloseOverlay(c)),c.addEventListener("click",g=>{g.target===c&&window.fdCloseOverlay(c)});let m=!1;p.addEventListener("click",async()=>{if(m){window.fdCloseOverlay(c);return}if(!c.isConnected)return;if(p.disabled=!0,p.innerHTML='<span style="display:inline-flex;align-items:center;gap:6px"><svg style="animation:spin 0.8s linear infinite;width:14px;height:14px" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><path d="M12 2v4M12 18v4M4.93 4.93l2.83 2.83M16.24 16.24l2.83 2.83M2 12h4M18 12h4M4.93 19.07l2.83-2.83M16.24 7.76l2.83-2.83"/></svg>'+t("share_dlg_creating")+"</span>",!document.getElementById("fd-spin-style")){const w=document.createElement("style");w.id="fd-spin-style",w.textContent="@keyframes spin{to{transform:rotate(360deg)}}",document.head.appendChild(w)}const g=c.querySelector("#sh-upload-policy")?.value??"none",b={path:e,is_dir:n,require_account:c.querySelector("#sh-require-account")?.checked??!1,track_stats:c.querySelector("#sh-stats")?.checked??!1,allow_anon_upload:n?g==="anon":!1,allow_auth_upload:n?g==="auth":!1,allow_preview:c.querySelector("#sh-allow-preview")?.checked??!1,allow_cdn_embed:n?!1:c.querySelector("#sh-cdn-embed")?.checked??!1,expires_at:l()};try{let k=function(){navigator.clipboard.writeText(y).then(()=>{u.textContent=t("share_dlg_copied"),u.style.background="#15803d",setTimeout(()=>{u.textContent=t("share_dlg_copy"),u.style.background="#16a34a"},2e3)}).catch(()=>{d.select()})};var x=k;const w=await apiCall("/api/v1/shares","POST",b);if(!c.isConnected)return;const y=`${window.location.origin}/share/${w.token}`;f.style.display="block",d.value=y,u.addEventListener("click",k),k(),p.textContent=t("share_dlg_done"),p.style.background="#16a34a",p.disabled=!1,m=!0}catch(w){if(!c.isConnected)return;p.disabled=!1,p.textContent=t("share_dlg_create"),w.message!=="SESSION_EXPIRED"&&showMessage(t("share_dlg_failed"),w.message)}})}function _smEnsureStyle(){if(document.getElementById("sm-style"))return;const e=document.createElement("style");e.id="sm-style",e.textContent=`
#share-manager-overlay .sm-panel{max-width:880px;width:95vw;max-height:88vh;display:flex;flex-direction:column;padding:0;overflow:hidden}
.sm-head{display:flex;justify-content:space-between;align-items:center;gap:12px;padding:14px 20px;border-bottom:1px solid var(--fd-border,#e2e8f0);flex-shrink:0}
.sm-head h3{font-size:18px;font-weight:700;margin:0}
.sm-close{background:none;border:none;font-size:20px;line-height:1;padding:4px;cursor:pointer;color:var(--fd-muted,#64748b)}
.sm-filters{display:none;flex-wrap:wrap;gap:6px;padding:10px 20px;border-bottom:1px solid var(--fd-border,#e2e8f0);flex-shrink:0}
.sm-filter{border:1px solid var(--fd-border,#e2e8f0);background:none;color:var(--fd-muted,#64748b);border-radius:999px;padding:3px 10px;font-size:12px;font-weight:600;cursor:pointer;white-space:nowrap;flex-shrink:0}
.sm-filter[aria-pressed="true"]{background:#2563eb;border-color:#2563eb;color:#fff}
.sm-filter span{opacity:.75}
.sm-body{overflow-y:auto;padding:16px 20px;flex:1}
.sm-list{display:grid;grid-template-columns:repeat(auto-fill,minmax(340px,1fr));gap:12px;align-items:start}
.sm-empty{grid-column:1/-1;color:var(--fd-muted,#64748b);font-size:14px;margin:0}
.sm-card{border:1px solid var(--fd-border,#e2e8f0);border-radius:12px;padding:12px 14px;min-width:0}
.sm-top{display:flex;gap:10px;align-items:flex-start;min-width:0}
.sm-icon{font-size:20px;line-height:1.3;flex-shrink:0}
.sm-main{flex:1;min-width:0}
.sm-title{display:flex;align-items:center;gap:8px;flex-wrap:wrap;min-width:0}
.sm-name{font-weight:600;font-size:14px;min-width:0;max-width:100%;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.sm-badge{border-radius:999px;padding:1px 8px;font-size:11px;font-weight:600;white-space:nowrap;flex-shrink:0;background:#fef3c7;color:#92400e}
.sm-badge.expired{background:#fee2e2;color:#b91c1c}
.sm-path{font-size:11px;color:var(--fd-muted,#64748b);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;direction:rtl;text-align:left}
.sm-meta{font-size:11px;color:var(--fd-muted,#64748b);margin-top:2px}
.sm-opts{display:grid;grid-template-columns:repeat(auto-fill,minmax(150px,1fr));gap:6px 14px;margin-top:10px}
.sm-opts label{display:flex;align-items:flex-start;gap:7px;font-size:13px;cursor:pointer;min-width:0}
.sm-opts input{flex-shrink:0;margin-top:3px}
.sm-exp{display:flex;align-items:center;gap:6px;flex-wrap:wrap;font-size:13px;margin-top:10px}
.sm-exp input{padding:3px 7px;border:1px solid var(--fd-border,#e2e8f0);border-radius:6px;font-size:12px;color:var(--fd-text,#1e293b);background:var(--fd-input-bg,#fff);max-width:100%}
.sm-expiry-clear{background:none;border:1px solid var(--fd-border,#e2e8f0);border-radius:6px;padding:3px 7px;cursor:pointer;font-size:11px;color:#94a3b8}
.sm-never{font-size:12px;color:var(--fd-muted,#64748b)}
.sm-cdn{margin-top:10px;padding:10px;background:#fefce8;border:1px solid #fde047;border-radius:8px}
.sm-cdn-title{font-size:11px;color:#854d0e;font-weight:600;margin-bottom:5px}
.sm-cdn-row{display:flex;gap:6px}
.sm-cdn-row input{flex:1;min-width:0;font-size:11px;padding:4px 7px;border:1px solid #fde047;border-radius:5px;background:#fff;color:#1e293b}
.sm-cdn-row button{background:#a16207;color:#fff;border:none;border-radius:5px;padding:4px 10px;cursor:pointer;font-size:11px;flex-shrink:0}
.sm-actions{display:flex;gap:6px;justify-content:flex-end;margin-top:10px;padding-top:10px;border-top:1px solid var(--fd-border,#e2e8f0)}
.sm-actions button{border:none;border-radius:6px;padding:5px 11px;cursor:pointer;font-size:12px;color:#fff;white-space:nowrap}
.sm-actions .sm-stats-btn{background:#0369a1}
.sm-actions .sm-copy-btn{background:#2563eb}
.sm-actions .sm-delete-btn{background:#dc2626}
.sm-actions button:hover,.sm-cdn-row button:hover{filter:brightness(1.12)}
.sm-card .sm-copied{background:#15803d}
.sm-short{display:none}
.sm-takedown{margin-top:10px;padding:10px 12px;border-radius:8px;background:#fef2f2;color:#991b1b;font-size:12px;line-height:1.5}
.sm-takedown b{display:block;font-size:13px;margin-bottom:2px}
.sm-disabled .sm-opts,.sm-disabled .sm-exp{opacity:.55}
@media (max-width:560px){
  .sm-head,.sm-filters,.sm-body{padding-left:14px;padding-right:14px}
  .sm-filters{flex-wrap:nowrap;overflow-x:auto;scrollbar-width:none}
  .sm-list{grid-template-columns:1fr}
  .sm-actions button{flex:1 1 auto;padding:7px 8px}
  .sm-long{display:none}
  .sm-short{display:inline}
}
[data-theme="dark"] .sm-badge{background:#3a2e0b;color:#fcd34d}
[data-theme="dark"] .sm-badge.expired{background:#3b1618;color:#fca5a5}
[data-theme="dark"] .sm-takedown{background:#3b1618;color:#fca5a5}
[data-theme="dark"] .sm-cdn{background:#2a220a;border-color:#854d0e}
[data-theme="dark"] .sm-cdn-title{color:#fcd34d}
[data-theme="dark"] .sm-cdn-row input{background:#0d1520;color:#e2e8f0;border-color:#854d0e}
`,document.head.appendChild(e)}async function openShareManager(){await _fetchCanPublish(),_smEnsureStyle();const e=document.createElement("div");e.className="modal-overlay",e.id="share-manager-overlay",e.innerHTML=`
        <div class="modal-content sm-panel">
            <div class="sm-head">
                <h3>${t("shares_manager_title")}</h3>
                <button id="sm-close" class="sm-close" aria-label="${escapeHtmlAttr(t("close"))}">✕</button>
            </div>
            <div id="sm-filters" class="sm-filters" role="group" aria-label="${escapeHtmlAttr(t("shares_filter_label"))}"></div>
            <div id="sm-body" class="sm-body" tabindex="0">
                <p class="sm-empty">${t("loading")}</p>
            </div>
        </div>`,document.body.appendChild(e),document.getElementById("sm-close").addEventListener("click",()=>window.fdCloseOverlay(e)),e.addEventListener("click",n=>{n.target===e&&window.fdCloseOverlay(e)}),_smBindBody(e.querySelector("#sm-body")),_smFilter="all",await loadShareManager()}let _smFilter="all",_smShares=[],_smGen=0;const _smExpired=e=>!!e.expires_at&&new Date(e.expires_at)<new Date,_SM_FILTERS=[["all",()=>!0],["active",e=>!_smExpired(e)&&!e.disabled_at&&!e.target_state],["expired",_smExpired],["files",e=>!e.is_dir],["folders",e=>!!e.is_dir],["cdn",e=>!e.is_dir&&!!e.allow_cdn_embed],["uploads",e=>!!e.is_dir&&!!(e.allow_anon_upload||e.allow_auth_upload)],["account",e=>!!e.require_account],["stats",e=>!!e.track_stats],["disabled",e=>!!e.disabled_at],["broken",e=>!!e.target_state]],_smFilterFn=()=>(_SM_FILTERS.find(e=>e[0]===_smFilter)||_SM_FILTERS[0])[1];function _smRenderFilters(){const e=document.getElementById("sm-filters");if(e){if(_smShares.length<2){e.style.display="none";return}e.style.display="flex",e.innerHTML=_SM_FILTERS.map(([n,o])=>{const i=_smShares.filter(o).length;return!i&&n!=="all"&&n!==_smFilter?"":`<button type="button" class="sm-filter" data-filter="${n}" aria-pressed="${n===_smFilter}">${t("shares_filter_"+n)} <span>${i}</span></button>`}).join(""),e.querySelectorAll(".sm-filter").forEach(n=>n.addEventListener("click",()=>{_smFilter=n.dataset.filter,_smRenderFilters(),_smApplyFilter();const o=document.getElementById("sm-body");o&&(o.scrollTop=0)}))}}function _smApplyFilter(){const e=document.getElementById("sm-body");if(!e)return;const n=_smFilterFn(),o=new Map(_smShares.map(c=>[c.token,c]));e.querySelectorAll(".sm-card").forEach(c=>{const s=o.get(c.dataset.token);c.hidden=!(s&&n(s))});const i=e.querySelector("#sm-filter-empty");i&&(i.hidden=_smShares.some(n))}function _smRenderList(e,n){const o=++_smGen,i=document.createElement("div");i.className="sm-list",i.innerHTML=`<p id="sm-filter-empty" class="sm-empty" hidden>${t("shares_filter_empty")}</p>`,e.replaceChildren(i);let c=0;const s=()=>{if(o!==_smGen||!i.isConnected)return;const a=n?_smShares.length:Math.min(_smShares.length,c+(c?30:12));i.insertAdjacentHTML("beforeend",_smShares.slice(c,a).map(renderShareRow).join("")),c=a,_smApplyFilter(),c<_smShares.length&&setTimeout(s,0)};s()}function _smBindBody(e){e.addEventListener("mouseover",n=>{const o=n.target.closest(".fd-tooltip-wrap");o&&o.classList.toggle("fd-tooltip-below",o.getBoundingClientRect().top<240)}),e.addEventListener("change",async n=>{const o=n.target,i=o.dataset.token;if(o.classList.contains("sm-toggle")){const c=o.dataset.field;try{await apiCall(`/api/v1/shares/${i}`,"PATCH",{[c]:o.checked});const s=_smShares.find(a=>a.token===i);s&&(s[c]=o.checked,_smRenderFilters())}catch(s){showMessage(t("shares_update_failed"),s.message),o.checked=!o.checked}}else if(o.classList.contains("sm-expiry-input")){const c=o.value?new Date(o.value).toISOString():null;try{await apiCall(`/api/v1/shares/${i}`,"PATCH",{expires_at:c}),await loadShareManager({quiet:!0})}catch(s){showMessage(t("update_failed"),s.message)}}}),e.addEventListener("click",async n=>{const o=n.target.closest("button");if(!o||!e.contains(o))return;const i=o.dataset.token;if(o.classList.contains("sm-copy-btn"))navigator.clipboard.writeText(o.dataset.url).then(()=>{const c=o.innerHTML;o.textContent=t("share_dlg_copied"),o.classList.add("sm-copied"),setTimeout(()=>{o.innerHTML=c,o.classList.remove("sm-copied")},1500)});else if(o.classList.contains("sm-stats-btn")){if(o.disabled)return;const c=o.innerHTML;o.style.minWidth=o.offsetWidth+"px",o.disabled=!0,_loadingHtml(),o.innerHTML='<span style="display:inline-block;width:10px;height:10px;border:2px solid rgba(255,255,255,.5);border-top-color:#fff;border-radius:50%;animation:fd-spin .7s linear infinite;vertical-align:-1px"></span>';try{await openShareStats(i,o.dataset.name)}finally{o.disabled=!1,o.innerHTML=c,o.style.minWidth=""}}else if(o.classList.contains("sm-delete-btn")){if(!await showConfirmModal({title:t("shares_revoke_confirm_title"),message:t("shares_revoke_confirm_body"),danger:!0}))return;try{await apiCall(`/api/v1/shares/${i}`,"DELETE"),_smShares=_smShares.filter(s=>s.token!==i),_smShares.length?(o.closest(".sm-card")?.remove(),_smRenderFilters(),_smApplyFilter()):await loadShareManager({quiet:!0,refetch:!1})}catch(s){showMessage(t("shares_revoke_failed"),s.message)}}else if(o.classList.contains("sm-expiry-clear"))try{await apiCall(`/api/v1/shares/${i}`,"PATCH",{expires_at:null}),await loadShareManager({quiet:!0})}catch(c){showMessage(t("update_failed"),c.message)}})}async function loadShareManager({quiet:e=!1,refetch:n=!0}={}){const o=document.getElementById("sm-body");if(!o)return;const i=o.scrollTop;e||(o.innerHTML=Array.from({length:3},()=>`
        <div style="border:1px solid #e2e8f0;border-radius:10px;padding:14px;margin-bottom:10px">
            <span style="display:inline-block;width:160px;height:15px;border-radius:4px;
                background:linear-gradient(90deg,var(--fd-skel-base,#e2e8f0) 25%,var(--fd-skel-shine,#f1f5f9) 50%,var(--fd-skel-base,#e2e8f0) 75%);
                background-size:200% 100%;animation:fd-shimmer 1.4s infinite"></span><br>
            <span style="display:inline-block;width:100px;height:11px;border-radius:4px;margin-top:6px;
                background:linear-gradient(90deg,var(--fd-skel-base,#e2e8f0) 25%,var(--fd-skel-shine,#f1f5f9) 50%,var(--fd-skel-base,#e2e8f0) 75%);
                background-size:200% 100%;animation:fd-shimmer 1.4s infinite"></span>
        </div>`).join(""));try{if(n&&(_smShares=(await apiCall("/api/v1/shares","GET")).shares||[]),_smRenderFilters(),_smShares.length===0){++_smGen,o.innerHTML=`<p class="sm-empty">${t("shares_manager_empty")}</p>`;return}_smRenderList(o,e),e&&(o.scrollTop=i)}catch(c){o.innerHTML=`<p class="sm-empty" style="color:#ef4444">${escapeHtml(t("shares_load_failed",{msg:c.message}))}</p>`}}function _localDateTimeValue(e){const n=o=>String(o).padStart(2,"0");return`${e.getFullYear()}-${n(e.getMonth()+1)}-${n(e.getDate())}T${n(e.getHours())}:${n(e.getMinutes())}`}function _fmtExpiry(e){return e.toLocaleString(window.FDi18n?.lang||void 0,{year:"numeric",month:"2-digit",day:"2-digit",hour:"2-digit",minute:"2-digit"})}function renderShareRow(e){const n=`${window.location.origin}/share/${e.token}`,o=escapeHtmlAttr(n),i=e.path.split("/").pop()||e.path,c=escapeHtmlAttr(i),s=escapeHtmlAttr(e.path),a=escapeHtmlAttr(e.path.slice(0,e.path.length-i.length)||"/"),l=e.created_at?new Date(e.created_at).toLocaleDateString():"?";let r="",p="";const f=!!e.disabled_at;if(f&&(r=`<span class="sm-badge expired">🚫 ${t("shares_disabled_badge")}</span>`),e.expires_at){const b=new Date(e.expires_at);f||(r=b<new Date?`<span class="sm-badge expired">${t("shares_expired_label")} ${_fmtExpiry(b)}</span>`:`<span class="sm-badge">⏰ ${_fmtExpiry(b)}</span>`),p=_localDateTimeValue(b)}!f&&e.target_state==="trashed"?r=`<span class="sm-badge" title="${escapeHtml(t("shares_trashed_hint"))}">🗑 ${t("shares_trashed_badge")}</span>`:!f&&e.target_state==="missing"&&(r=`<span class="sm-badge expired" title="${escapeHtml(t("shares_missing_hint"))}">⚠ ${t("shares_missing_badge")}</span>`);const d=(b,x,w,y=!1)=>`<label><input type="checkbox" class="sm-toggle" data-token="${e.token}" data-field="${b}" ${x?"checked":""} ${y&&!x||f?"disabled":""}><span>${w}</span></label>`,u=f?`<div class="sm-takedown" role="note"><b>🚫 ${t("shares_disabled_badge")}</b>
            ${e.disabled_reason?escapeHtml(t("shares_disabled_reason",{reason:t("report_reason_"+e.disabled_reason)}))+"<br>":""}
            ${e.disabled_note?escapeHtml(t("shares_disabled_note",{note:e.disabled_note}))+"<br>":""}
            ${t("shares_disabled_hint")}</div>`:"",m=escapeHtmlAttr(t("shares_stats_button")),g=escapeHtmlAttr(t("shares_revoke_button"));return`<div class="sm-card${f?" sm-disabled":""}" data-token="${e.token}">
        <div class="sm-top">
            <span class="sm-icon" aria-hidden="true">${e.is_dir?"📁":"📄"}</span>
            <div class="sm-main">
                <div class="sm-title"><span class="sm-name" title="${c}">${c}</span>${r}</div>
                <div class="sm-path" title="${s}"><bdi>${a}</bdi></div>
                <div class="sm-meta">${t("shares_info_created")} ${l} · ${t("shares_access_count",{n:e.access_count||0})}</div>
            </div>
        </div>
        <div class="sm-opts">
            ${d("require_account",e.require_account,t("shares_info_account_requirement"))}
            ${d("track_stats",e.track_stats,t("shares_info_stats_tracking"))}
            ${d("allow_preview",e.allow_preview,t("shares_info_preview"))}
            ${e.is_dir?"":d("allow_cdn_embed",e.allow_cdn_embed,t("shares_info_cdn_embed"),!_canPublish)}
            ${e.is_dir?d("allow_anon_upload",e.allow_anon_upload,t("shares_info_uploads_anyone"),!_canPublish):""}
            ${e.is_dir?d("allow_auth_upload",e.allow_auth_upload,t("shares_info_uploads_auth_only")):""}
        </div>
        <div class="sm-exp">
            <span>${t("shares_info_expiry")}</span>
            <input type="datetime-local" class="sm-expiry-input" data-token="${e.token}" value="${p}" ${f?"disabled":""}
                aria-label="${escapeHtmlAttr(t("shares_info_expiry"))}">
            <button class="sm-expiry-clear" data-token="${e.token}" ${f?"disabled":""} title="${escapeHtmlAttr(t("shares_expiry_remove_title"))}"
                aria-label="${escapeHtmlAttr(t("shares_expiry_remove_title"))}">✕</button>
            ${e.expires_at?"":`<span class="sm-never">${t("shares_info_never")}</span>`}
        </div>
        ${e.allow_cdn_embed&&!e.is_dir&&!f?`
        <div class="sm-cdn">
            <div class="sm-cdn-title">${t("shares_cdn_embed_title")}
                <span class="fd-tooltip-wrap">
                    <span class="fd-tooltip-icon" style="font-family:Playwrite Norge;font-style:italic">i</span>
                    <div class="fd-tooltip-bubble">${t("shares_cdn_embed_tooltip")}</div>
                </span>
            </div>
            <div class="sm-cdn-row">
                <input type="text" readonly value="${o}" aria-label="${escapeHtmlAttr(t("shares_cdn_embed_title"))}">
                <button class="sm-copy-btn" data-url="${o}">${t("shares_copy_button")}</button>
            </div>
        </div>`:""}
        ${u}
        <div class="sm-actions">
            ${e.track_stats&&!f?`<button class="sm-stats-btn" data-token="${e.token}" data-name="${c}" title="${m}" aria-label="${m}"><span class="sm-long">${m}</span><span class="sm-short">📊</span></button>`:""}
            ${f?"":`<button class="sm-copy-btn" data-url="${o}"><span class="sm-long">${t("shares_copy_link_button")}</span><span class="sm-short">🔗 ${t("shares_copy_button")}</span></button>`}
            <button class="sm-delete-btn" data-token="${e.token}" title="${g}" aria-label="${g}"><span class="sm-long">${g}</span><span class="sm-short">🗑</span></button>
        </div>
    </div>`}function _shareActionLabel(e){const n=e||"view",o="share_action_"+n,i=t(o);return i!==o?i:n}async function openShareStats(e,n){try{const i=(await apiCall(`/api/v1/shares/${e}/stats`,"GET")).logs||[],c=`<span style="color:#94a3b8">${t("shares_stats_anonymous")}</span>`,s=i.length===0?`<tr><td colspan="3" style="padding:12px;color:#94a3b8;text-align:center">${t("shares_stats_no_accesses")}</td></tr>`:i.map(a=>`<tr style="border-top:1px solid #f1f5f9">
                <td style="padding:8px 12px;font-size:13px">${a.accessed_at?new Date(a.accessed_at).toLocaleString():"?"}</td>
                <td style="padding:8px 12px;font-size:13px">${a.username?escapeHtml(a.username):c}</td>
                <td style="padding:8px 12px;font-size:13px">${escapeHtmlAttr(_shareActionLabel(a.action))}</td>
            </tr>`).join("");showMessage(t("shares_stats_title",{name:n}),`<div tabindex="0" style="text-align:left;max-height:300px;overflow-y:auto"><table style="width:100%;border-collapse:collapse"><thead><tr style="background:#f8fafc">
                <th style="padding:8px 12px;font-size:12px;color:#64748b;font-weight:600;text-align:left">${t("shares_stats_col_time")}</th>
                <th style="padding:8px 12px;font-size:12px;color:#64748b;font-weight:600;text-align:left">${t("shares_stats_col_user")}</th>
                <th style="padding:8px 12px;font-size:12px;color:#64748b;font-weight:600;text-align:left">${t("shares_stats_col_action")}</th>
            </tr></thead><tbody>${s}</tbody></table></div>`,!0)}catch(o){showMessage(t("stats_error"),o.message)}}function openUploadQueuePanel(e){document.getElementById("upload-queue-panel")?.remove();const n=document.createElement("div");n.id="upload-queue-panel",n.style.cssText=`
        position:fixed;top:0;left:0;width:100%;height:100%;
        background:rgba(0,0,0,0.55);display:flex;align-items:center;
        justify-content:center;z-index:10000;font-family:Inter,sans-serif;
    `;function o(){const c=window._uploadQueue||[],s=200,a=Math.max(0,c.length-s),l=c.length===0?`<p style="color:#94a3b8;text-align:center;padding:1.5rem 0">${t("queue_empty")}</p>`:c.slice(0,s).map((r,p)=>`
                <div style="display:flex;align-items:center;gap:10px;padding:10px 0;border-bottom:1px solid #334155"
                     data-qi="${p}">
                    <span style="font-size:18px">📄</span>
                    <div style="flex:1;min-width:0">
                        <div style="font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis"
                             title="${escapeHtmlAttr(r.file.name)}">${escapeHtml(r.file.name)}</div>
                        <div style="font-size:11px;color:#94a3b8">
                            ${formatBytes(r.file.size)} · ${escapeHtml(r.destRel)}
                        </div>
                    </div>
                    <button class="qp-remove" data-qi="${p}"
                        style="background:#dc2626;color:white;border:none;border-radius:6px;
                               padding:4px 10px;cursor:pointer;font-size:12px;flex-shrink:0">
                        ${t("queue_remove")}
                    </button>
                </div>`).join("")+(a?`<p style="color:#94a3b8;text-align:center;padding:.75rem 0;font-size:12px">${t("queue_more",{n:a})}</p>`:"");return`
        <div style="background:#0f172a;border-radius:14px;padding:0 1.5rem 1.5rem;
                    width:95vw;max-width:560px;max-height:80vh;overflow-y:auto;
                    color:#e2e8f0;position:relative">
            <div style="position:sticky;top:0;z-index:1;background:#0f172a;padding-top:1.5rem;
                        display:flex;justify-content:space-between;align-items:center;gap:10px;
                        margin-bottom:.5rem;border-bottom:1px solid #334155;padding-bottom:.75rem">
                <span style="font-weight:700;font-size:16px;min-width:0">📋 ${t("queue_title",{n:c.length})}</span>
                <span style="display:flex;gap:8px;align-items:center;flex-shrink:0">
                    ${c.length>0?`<button id="qp-clear-all"
                        style="background:#64748b;color:white;border:none;border-radius:7px;
                               padding:6px 12px;cursor:pointer;font-size:12px">${t("queue_clear_all")}</button>`:""}
                    <button id="qp-close" aria-label="${escapeHtmlAttr(t("close"))}" style="background:rgba(255,255,255,0.1);border:none;color:white;
                        border-radius:50%;width:28px;height:28px;cursor:pointer;font-size:16px;
                        display:flex;align-items:center;justify-content:center">✕</button>
                </span>
            </div>
            <div id="qp-list">${l}</div>
        </div>`}function i(){n.innerHTML=o(),n.querySelector("#qp-close").addEventListener("click",()=>{n.remove(),e&&e()}),n.querySelector("#qp-clear-all")?.addEventListener("click",()=>{window._uploadQueue=[],i(),e&&e()}),n.querySelectorAll(".qp-remove").forEach(c=>{c.addEventListener("click",()=>{const s=+c.dataset.qi;window._uploadQueue.splice(s,1),i(),e&&e()})}),n.addEventListener("click",c=>{c.target===n&&(n.remove(),e&&e())})}document.body.appendChild(n),i()}function openInterruptedManager(e){document.getElementById("interrupted-manager-panel")?.remove();const n=document.createElement("div");n.id="interrupted-manager-panel",n.className="modal-overlay",n.style.cssText=`
        position:fixed;top:0;left:0;width:100%;height:100%;
        background:rgba(0,0,0,0.55);display:flex;align-items:center;
        justify-content:center;z-index:10000;font-family:Inter,sans-serif;
    `;function o(a){const l=a.length===0?`<p style="color:#94a3b8;text-align:center;padding:1.5rem 0">${t("im_empty")}</p>`:a.map((r,p)=>{const f=r.total>0?Math.min(100,Math.round((r.nextChunkIdx||0)*(r.chunkSize||1)/r.total*100)):0;return`
                <div style="padding:12px 0;border-bottom:1px solid #334155" data-im="${p}">
                    <div style="display:flex;align-items:flex-start;gap:10px">
                        <span style="font-size:22px;margin-top:2px">📄</span>
                        <div style="flex:1;min-width:0">
                            <div style="font-weight:600;white-space:nowrap;overflow:hidden;
                                        text-overflow:ellipsis;margin-bottom:2px"
                                 title="${escapeHtmlAttr(r.filename)}" data-fd-notranslate>${escapeHtml(r.filename)}</div>
                            <div style="font-size:11px;color:#94a3b8;margin-bottom:6px" data-fd-notranslate>
                                ${formatBytes(r.total)} · ${escapeHtml(r.destRel)}
                            </div>
                            <div style="background:#1e293b;border-radius:4px;height:6px;margin-bottom:4px">
                                <div style="background:#22c55e;height:6px;border-radius:4px;width:${f}%"></div>
                            </div>
                            <div style="font-size:11px;color:#64748b">${t("im_progress",{pct:f})}</div>
                        </div>
                        <div style="display:flex;flex-direction:column;gap:5px;flex-shrink:0">
                            <button class="im-resume" data-im="${p}"
                                style="background:#15803d;color:white;border:none;border-radius:6px;
                                       padding:5px 12px;cursor:pointer;font-size:12px;font-weight:600">
                                ▶ ${t("im_resume")}
                            </button>
                            <button class="im-discard" data-im="${p}"
                                style="background:#dc2626;color:white;border:none;border-radius:6px;
                                       padding:5px 12px;cursor:pointer;font-size:12px">
                                🗑 ${t("im_discard")}
                            </button>
                        </div>
                    </div>
                </div>`}).join("");return`
        <div class="fd-modal-panel-in" style="background:#0f172a;border-radius:14px;padding:1.5rem;
                    width:95vw;max-width:600px;max-height:82vh;overflow-y:auto;
                    color:#e2e8f0;position:relative">
            <div style="display:flex;justify-content:space-between;align-items:center;
                        margin-bottom:1rem;border-bottom:1px solid #334155;padding-bottom:.75rem">
                <span style="font-weight:700;font-size:16px">⟳ ${t("im_title",{n:a.length})}</span>
                <button id="im-close" style="background:rgba(255,255,255,0.1);border:none;color:white;
                    border-radius:50%;width:28px;height:28px;cursor:pointer;font-size:16px;
                    display:flex;align-items:center;justify-content:center">✕</button>
            </div>
            <p style="font-size:12px;color:#64748b;margin-bottom:12px">
                ${t("im_hint",{resume:`<strong style="color:#22c55e">${t("im_resume")}</strong>`})}
            </p>
            <div id="im-list">${l}</div>
            ${a.length>1?`<div style="margin-top:1rem;text-align:right">
                <button id="im-discard-all"
                    style="background:#64748b;color:white;border:none;border-radius:7px;
                           padding:6px 14px;cursor:pointer;font-size:12px">${t("im_discard_all")}</button>
            </div>`:""}
        </div>`}async function i(a){let l=a.nextChunkIdx||0;try{const p=await fetchWithFallback(`${API_BASE_URL}/api/v1/upload_session/${a.uploadToken}/status`,{method:"GET",headers:authToken?{Authorization:`Bearer ${authToken}`}:{}});if(p.ok){const f=await p.json();if(f.missing_chunks&&f.missing_chunks.length>0)l=f.missing_chunks[0];else if(!f.missing_chunks||f.missing_chunks.length===0){await fetchWithFallback(`${API_BASE_URL}/api/v1/upload_session/${a.uploadToken}/complete`,{method:"POST",headers:authToken?{Authorization:`Bearer ${authToken}`}:{}}),removeInterruptedUpload(a.uploadToken),e&&e(),n.remove(),loadDirectory(currentPath,{quiet:!0});return}}else{removeInterruptedUpload(a.uploadToken),e&&e(),s(getAllInterruptedUploads()),showMessage(t("im_expired_title"),t("im_expired_body",{name:a.filename}));return}}catch{}for(const p of activeUploads.values())if(p.uploadToken===a.uploadToken&&!p.paused&&["uploading","verifying"].includes(p.status)){showMessage(t("im_already_running_title"),t("im_already_running_body",{name:a.filename}));return}const r=document.createElement("input");r.type="file",r.style.display="none",document.body.appendChild(r),r.click(),r.addEventListener("change",async()=>{if(document.body.removeChild(r),!r.files.length)return;const p=r.files[0];if(p.name!==a.filename||p.size!==a.total){showMessage(t("im_mismatch_title"),t("im_mismatch_body",{expected:a.filename,expected_size:formatBytes(a.total),got:p.name,got_size:formatBytes(p.size)}));return}n.remove(),uploadChunked(p,a.destRel,{ownerType:a.ownerType,shareToken:a.shareToken||"",resumeToken:a.uploadToken,resumeFromChunk:l,resumeChunkSize:a.chunkSize,resumeAnonToken:a.anonDeviceToken}).then(()=>{loadDirectory(currentPath,{quiet:!0}),e&&e()}).catch(f=>{f.name!=="PauseSignal"&&f.message!=="Upload cancelled"&&showMessage(t("im_resume_failed"),f.message),e&&e()})})}function c(){_detachModalKeys(),window.fdCloseOverlay(n),e&&e()}function s(a){n.innerHTML=o(a),n.querySelector("#im-close").addEventListener("click",c),n.addEventListener("click",l=>{l.target===n&&c()}),_attachModalKeys(null,c),n.querySelector("#im-discard-all")?.addEventListener("click",()=>{getAllInterruptedUploads().forEach(l=>removeInterruptedUpload(l.uploadToken)),s(getAllInterruptedUploads()),e&&e()}),n.querySelectorAll(".im-resume").forEach(l=>{l.addEventListener("click",async()=>{const p=getAllInterruptedUploads()[+l.dataset.im];p&&await i(p)})}),n.querySelectorAll(".im-discard").forEach(l=>{l.addEventListener("click",()=>{const p=getAllInterruptedUploads()[+l.dataset.im];p&&(removeInterruptedUpload(p.uploadToken),fetchWithFallback(`${API_BASE_URL}/api/v1/upload_session/${p.uploadToken}/cancel`,{method:"DELETE",headers:authToken?{Authorization:`Bearer ${authToken}`}:{}}).catch(()=>{}),s(getAllInterruptedUploads()),e&&e())})})}document.body.appendChild(n),s(getAllInterruptedUploads())}document.addEventListener("DOMContentLoaded",()=>{if("serviceWorker"in navigator){const p=()=>navigator.serviceWorker.register(_APP_BASE+"/sw.js",{scope:_APP_BASE+"/"}).catch(f=>{console.warn("[FluxDrop] SW registration failed:",f)});if(document.readyState==="complete"?p():window.addEventListener("load",p,{once:!0}),_APP_BASE===""&&navigator.serviceWorker.getRegistrations){const f=location.origin+"/fluxdrop_pp/";navigator.serviceWorker.getRegistrations().then(d=>{d.filter(u=>u.scope===f).forEach(u=>u.unregister())}).catch(()=>{})}}let e=null,n=!1;function o(){if(document.getElementById("offline-banner"))return;const p=document.createElement("div");p.id="offline-banner",p.style.cssText=["position:fixed;top:0;left:0;width:100%;z-index:99999","background:#1e293b;color:#e2e8f0","display:flex;align-items:center;justify-content:center;gap:10px","padding:10px 16px;font-family:Inter,sans-serif;font-size:14px","font-weight:500;box-shadow:0 2px 8px rgba(0,0,0,0.3)","transform:translateY(-100%);transition:transform 0.3s ease"].join(";"),p.innerHTML=`
            <span style="font-size:18px">📡</span>
            <span id="offline-banner-text">Seems like you're offline. Please connect to the internet to access FluxDrop.</span>
        `,document.body.prepend(p),requestAnimationFrame(()=>requestAnimationFrame(()=>{p.style.transform="translateY(0)"}))}function i(){const p=document.getElementById("offline-banner");p&&(p.style.transform="translateY(-100%)",setTimeout(()=>p.remove(),320))}async function c(){try{const p=await fetch(`${API_BASE_URL}/api/v1/upload_session/config`,{method:"HEAD",cache:"no-store",signal:AbortSignal.timeout(4e3)});return p.ok||p.status<500}catch{return!1}}function s(){e||(e=setInterval(async()=>{if(await c())n=!1,i(),clearInterval(e),e=null;else{const f=document.getElementById("offline-banner-text");f&&(f.textContent="You're offline — retrying connection…")}},5e3))}function a(){n||(n=!0,o(),s())}function l(){c().then(p=>{p&&(n=!1,i(),clearInterval(e),e=null)})}window.addEventListener("offline",a),window.addEventListener("online",l),navigator.onLine||a(),document.addEventListener("keydown",p=>{if(p.key==="Escape"){if(!document.getElementById("preview-modal").classList.contains("hidden"))closePreview();else if(document.getElementById("mv-dialog-overlay"))window.fdCloseOverlay(document.getElementById("mv-dialog-overlay"));else if(document.getElementById("share-dialog-overlay"))window.fdCloseOverlay(document.getElementById("share-dialog-overlay"));else if(document.getElementById("ap-edit-overlay"))window.fdCloseOverlay(document.getElementById("ap-edit-overlay"));else if(document.getElementById("admin-panel-overlay"))window.fdCloseOverlay(document.getElementById("admin-panel-overlay"));else if(document.getElementById("profile-panel-overlay"))window.fdCloseOverlay(document.getElementById("profile-panel-overlay"));else if(document.getElementById("share-manager-overlay"))window.fdCloseOverlay(document.getElementById("share-manager-overlay"));else if(document.getElementById("profile-menu-modal"))window.fdCloseOverlay(document.getElementById("profile-menu-modal"));else if(!document.getElementById("message-modal").classList.contains("hidden"))hideModal("message-modal");else if(document.getElementById("trash-overlay"))window.fdCloseOverlay(document.getElementById("trash-overlay"));else if(document.getElementById("fd-ctx-menu"))_dismissContextMenu();else if(_selectedPaths.size>0&&!document.getElementById("trash-overlay")){const f=document.activeElement;if(f&&(f.tagName==="INPUT"&&f.type!=="checkbox"||f.tagName==="TEXTAREA"||f.isContentEditable))return;_clearSelection(),_updateSelBar()}}}),document.addEventListener("keydown",p=>{if(p.key!=="Delete")return;const f=document.activeElement;f&&(f.tagName==="INPUT"||f.tagName==="TEXTAREA"||f.isContentEditable)||document.getElementById("preview-modal").classList.contains("hidden")&&(document.getElementById("mv-dialog-overlay")||document.getElementById("share-dialog-overlay")||document.getElementById("ap-edit-overlay")||document.getElementById("admin-panel-overlay")||document.getElementById("profile-panel-overlay")||document.getElementById("share-manager-overlay")||document.getElementById("profile-menu-modal")||document.getElementById("trash-overlay")||document.getElementById("fd-conflict-overlay")||_selectedPaths.size!==0&&(p.preventDefault(),_trashSelectedPaths([..._selectedPaths])))}),new URLSearchParams(window.location.search).has("verified")&&(showMessage(t("verify_success_title"),t("verify_success_msg")),window.history.replaceState({},document.title,window.location.pathname)),renderApp(),setTimeout(async()=>{if(!("serviceWorker"in navigator)||!navigator.serviceWorker.controller)return;try{if(sessionStorage.getItem("fd_just_updated")==="1"){sessionStorage.removeItem("fd_just_updated");return}}catch{}if(!SCRIPT_VERSION_RAW.includes("@@"))try{if(await new Promise((d,u)=>{const m=new MessageChannel;m.port1.onmessage=g=>g.data?.version?d(g.data.version):u(),navigator.serviceWorker.controller.postMessage({type:"GET_VERSION"},[m.port2]),setTimeout(()=>u(new Error("sw-timeout")),3e3)})===SCRIPT_VERSION)return}catch{}const p=[_APP_BASE+"/index.html",_APP_BASE+"/script.js"];try{const f=await caches.open("fluxdrop-v-456c4393");(await Promise.all(p.map(async u=>{try{const m=await fetch(u,{method:"HEAD",cache:"no-store",signal:AbortSignal.timeout(8e3)});if(!m.ok)return!1;const g=await f.match(u,{ignoreMethod:!0});if(!g)return!0;const b=m.headers.get("ETag"),x=g.headers.get("ETag");if(b&&x)return b!==x;const w=m.headers.get("Last-Modified"),y=g.headers.get("Last-Modified");if(w&&y)return w!==y;const k=m.headers.get("Content-Length"),h=g.headers.get("Content-Length");return!!(k&&h&&k!==h)}catch{return!1}}))).some(u=>u)&&_showUpdateBanner()}catch{}},2e3)});function initFooter(){const e=document.createElement("footer");if(e.id="fluxdrop-footer",Object.assign(e.style,{width:"100%",maxWidth:"64rem",marginTop:"auto",paddingTop:"0.75rem",paddingBottom:"0.5rem",color:"#475569",fontSize:"11px",fontFamily:"sans-serif",fontWeight:"300",textAlign:"right",lineHeight:"1.5"}),!document.getElementById("fd-retry-pulse-style")){const s=document.createElement("style");s.id="fd-retry-pulse-style",s.textContent="@keyframes fd-retry-pulse{0%,100%{opacity:1}50%{opacity:.45}}",document.head.appendChild(s)}const n=(s,a)=>`
        <div>${escapeHtml(t("footer_fluxdrop_pp"))} | <a href="https://github.com/ArsenijN/server/" style="color: inherit; text-decoration: underline;">${escapeHtml(t("footer_github_repo"))}</a></div>
        <div>${escapeHtml(t("footer_creator_note"))}</div>
        <div><button onclick="showPolicyModal('tos')" style="background:none; border:none; color:inherit; cursor:pointer; text-decoration:underline; padding:0; font:inherit;">${escapeHtml(t("footer_tos"))}</button> | <button onclick="showPolicyModal('pp')" style="background:none; border:none; color:inherit; cursor:pointer; text-decoration:underline; padding:0; font:inherit;">${escapeHtml(t("footer_pp"))}</button></div>
        <div>Script v.${SCRIPT_VERSION} · SW v.${s} · Server v.${a||"?"}</div>
    `;let o="...",i="...";const c=()=>{e.innerHTML=n(o,i)};if(e.innerHTML=n(o,i),document.body.appendChild(e),document.addEventListener("fd-locale-change",c),navigator.serviceWorker&&navigator.serviceWorker.controller){const s=new MessageChannel;s.port1.onmessage=a=>{a.data&&a.data.version&&(o=a.data.version,c())},navigator.serviceWorker.controller.postMessage({type:"GET_VERSION"},[s.port2])}else o="N/A",c();fetch(API_BASE_URL+"/api/v1/status.json",{cache:"no-store"}).then(s=>s.ok?s.json():null).then(s=>{s&&s.server_version&&(i=s.server_version,c())}).catch(()=>{i="?",c()})}document.addEventListener("DOMContentLoaded",initFooter);const _NOTICE_SEEN_KEY="fluxdrop_notice_seen",_NOTICE_ACCENT={info:"#38bdf8",ok:"#4ade80",warning:"#fbbf24",critical:"#f87171"};function _noticeSeen(e){try{return localStorage.getItem(_NOTICE_SEEN_KEY)===String(e)}catch{return!1}}function _markNoticeSeen(e){try{localStorage.setItem(_NOTICE_SEEN_KEY,String(e))}catch{}}function _noticeLang(){try{return(localStorage.getItem("fluxdrop_lang")||"en").toLowerCase()}catch{return"en"}}function _noticeText(e){const n=e.i18n||{},o=_noticeLang(),i=n[o]||n[o.split("-")[0]]||{};return{title:i.title||e.title||"",body:i.body||e.body||""}}let _activeNotice=null;function _renderNotice(e){const n=_noticeText(e);document.getElementById("notice-modal-accent").style.background=_NOTICE_ACCENT[e.level]||_NOTICE_ACCENT.info,document.getElementById("notice-modal-title").textContent=n.title;const o=document.getElementById("notice-modal-body");o.textContent=n.body,o.style.display=n.body?"":"none";const i=document.getElementById("notice-modal-meta");if(e.expires_at){const s=new Date(e.expires_at.replace(" ","T")+"Z");i.textContent=isNaN(s)?"":s.toLocaleString()}else i.textContent="";i.style.display=i.textContent?"":"none";const c=document.getElementById("notice-modal-ok");c.textContent=window.t?t("ok"):"OK"}document.addEventListener("fd-locale-change",()=>{_activeNotice&&!document.getElementById("notice-modal")?.classList.contains("hidden")&&_renderNotice(_activeNotice)});async function checkSiteNotice(){let e=null;try{const i=await fetch(`${API_BASE_URL}/api/v1/notice`,{cache:"no-store"});if(!i.ok)return;e=(await i.json()).notice}catch{return}if(!e||!(e.level==="critical")&&_noticeSeen(e.id))return;_activeNotice=e,_renderNotice(e);const o=()=>{_activeNotice=null,_markNoticeSeen(e.id),hideModal("notice-modal")};document.getElementById("notice-modal-ok").onclick=o,showModal("notice-modal"),_attachModalKeys(o,o)}document.addEventListener("DOMContentLoaded",checkSiteNotice),(function(){const e=new URLSearchParams(location.search).get("policy");e!=="tos"&&e!=="pp"||window.addEventListener("load",()=>setTimeout(()=>{const n=new URL(location.href);n.searchParams.delete("policy"),history.replaceState(history.state,"",n.pathname+n.search+n.hash),showPolicyModal(e)},300))})();function fdModalGallery(){document.getElementById("fd-modal-gallery")?.remove();const e=()=>{const r=_getFileRows()[0];return r||showToast("Open a folder that has files first",{type:"error"}),r},n=new Set(["message-modal","notice-modal","preview-modal"].map(r=>document.getElementById(r)).filter(Boolean)),o=()=>{document.querySelectorAll('[role="dialog"], .modal-overlay, [id$="-overlay"], #profile-menu-modal, #fd-auth-modal, #fd-info-panel, #fd-ctx-menu, #upload-queue-panel, #interrupted-manager-panel, #fd-update-banner, [id^="fd-spinner-"]').forEach(r=>{r.id!=="fd-modal-gallery"&&(n.has(r)?r.classList.add("hidden"):r.remove())})},i=()=>new Promise(r=>{const p=document.createElement("canvas");p.width=p.height=256;const f=p.getContext("2d"),d=f.createLinearGradient(0,0,256,256);d.addColorStop(0,"#2563eb"),d.addColorStop(1,"#7c3aed"),f.fillStyle=d,f.fillRect(0,0,256,256),p.toBlob(u=>r(new File([u],"sample.png",{type:"image/png"})),"image/png")}),c=[["Basics",[["Message",()=>showMessage(t("file_info_title"),"Sample message text.")],["Prompt",()=>showPromptModal({title:t("new_folder")||"Prompt",label:"Name",defaultValue:"example"})],["Confirm",()=>showConfirmModal({title:t("trash"),message:"Sample confirmation text."})],["Spinner (2 s)",()=>{const r=showSpinnerOverlay(t("mv_renaming"),{minMs:0});setTimeout(()=>r&&r(),2e3)}],["Toast: info",()=>showToast("Sample info",{type:"info"})],["Toast: success",()=>showToast("Sample success")],["Toast: error",()=>showToast("Sample error",{type:"error"})],["Update banner",()=>_showUpdateBanner()]]],["Account",[["Login",()=>_showAuthModal("login")],["Register",()=>_showAuthModal("register")],["Welcome screen",()=>_showWelcomeScreen()],["Profile menu",()=>openProfileMenu()],["Profile panel",()=>openProfilePanel()],["Avatar editor",async()=>_showAvatarEditor(await i(),()=>{})],["Admin panel",()=>openAdminPanel()]]],["Policies",[["Terms",()=>showPolicyModal("tos")],["Privacy",()=>showPolicyModal("pp")],["Agreement prompt (preview)",()=>_showPolicyAgreementModal("tos","",()=>{},{preview:!0})]]],["Files",[["Context menu",()=>{const r=e();r&&_showContextMenu(260,220,r)}],["Info panel",()=>{const r=e();r&&_showFileInfo(r)}],["⚠ Move / rename / copy",()=>{const r=e();r&&openMoveDialog(r.dataset.path)}],["Name clash (upload)",()=>_askUploadConflict({name:"example.txt",size:2048,lastModified:Date.now()},"/example.txt",{existing:{name:"example.txt",size:1900,mtime:new Date(Date.now()-864e5).toISOString()}})],["Trash",()=>openTrashView()],["Trash batch notice",()=>{localStorage.removeItem(_TRASH_BATCH_NOTICE_KEY),_showTrashBatchNotice(3,30)}],["Upload queue",()=>openUploadQueuePanel(()=>{})],["Interrupted uploads",()=>openInterruptedManager(()=>{})]]],["Sharing",[["⚠ Share dialog (creates a link)",()=>{const r=e();r&&openShareDialog(r.dataset.path,r.dataset.isDir==="1")}],["Share manager",()=>openShareManager()]]]],s=document.createElement("div");s.id="fd-modal-gallery",s.setAttribute("role","complementary"),s.setAttribute("aria-label","Modal gallery"),s.style.cssText="position:fixed;left:12px;bottom:12px;z-index:2147483000;width:230px;max-height:70vh;overflow:auto;background:#0f172a;color:#e2e8f0;border:1px solid #334155;border-radius:10px;box-shadow:0 8px 30px rgba(0,0,0,.4);font:12px Inter,sans-serif;padding:8px";const a="display:block;width:100%;text-align:left;margin:2px 0;padding:4px 8px;border:none;border-radius:5px;background:#1e293b;color:#e2e8f0;cursor:pointer;font:inherit";s.innerHTML=`<div style="display:flex;align-items:center;gap:4px;margin-bottom:6px">
            <strong style="flex:1">Modal gallery</strong>
            <button data-lang="en" style="${a};width:auto;display:inline-block">EN</button>
            <button data-lang="uk" style="${a};width:auto;display:inline-block">UK</button>
            <button data-close style="${a};width:auto;display:inline-block" aria-label="Close gallery">✕</button>
        </div>
        <button data-closeall style="${a};background:#7f1d1d">Close all open modals</button>`+c.map(([r,p],f)=>`<div style="margin:8px 0 2px;color:#94a3b8;font-weight:600">${r}</div>`+p.map(([d],u)=>`<button data-entry="${f}:${u}" style="${a}">${escapeHtml(d)}</button>`).join("")).join("");let l=null;s.addEventListener("click",async r=>{const p=r.target.closest("button");if(!p)return;if(r.stopPropagation(),p.hasAttribute("data-close"))return s.remove();if(p.hasAttribute("data-closeall"))return o();if(p.dataset.lang){if(await FDi18n.setLang(p.dataset.lang),!l)return}else l=p.dataset.entry;const[f,d]=l.split(":").map(Number);o();try{await c[f][1][d][1]()}catch(u){console.error("[modal gallery]",u),showToast(String(u.message||u),{type:"error"})}}),document.body.appendChild(s)}window.fdModalGallery=fdModalGallery,document.addEventListener("DOMContentLoaded",()=>{new URLSearchParams(location.search).has("modals")&&setTimeout(fdModalGallery,1500)});
//# sourceMappingURL=script.js.map
