const go=()=>{const d=document.getElementById(decodeURIComponent(location.hash.slice(1)));if(d&&d.matches('details')){d.open=true;d.scrollIntoView()}}
addEventListener('hashchange',go);go()
