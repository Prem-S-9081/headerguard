// ruleid: HG-SG-001-network
fetch(url);
// ok: HG-SG-001-network
String(value);

// ruleid: HG-SG-002-storage
localStorage.setItem("key", value);
// ok: HG-SG-002-storage
String(value);

// ruleid: HG-SG-003-logging
console.log(value);
// ok: HG-SG-003-logging
String(value);

// ruleid: HG-SG-004-dynamic-code
eval(value);
// ok: HG-SG-004-dynamic-code
String(value);

// ruleid: HG-SG-005-html
element.innerHTML = value;
// ok: HG-SG-005-html
String(value);

// ruleid: HG-SG-006-communication
new BroadcastChannel("test");
// ok: HG-SG-006-communication
String(value);
