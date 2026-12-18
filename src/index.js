const COOKIE_NAME = "labyrinthe_session";
const SESSION_DURATION = 60 * 60 * 24 * 7;

const PLAYER_ROLES = [
  "1557125594251141130",
  "1557140116114382952",
  "1557140446973665446"
];

const STAFF_ROLE = "1557125501141647451";
const MANAGER_ROLE = "1557125422976602192";

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === "/auth/login") {
      return login(url, env);
    }

    if (url.pathname === "/auth/callback") {
      return callback(request, env);
    }

    if (url.pathname === "/auth/logout") {
      return logout();
    }

    if (url.pathname === "/auth/status") {
      return authStatus(request, env);
    }

    if (url.pathname === "/") {
      return env.ASSETS.fetch(request);
    }

    if (url.pathname === "/reglement-rp.html") {
      return env.ASSETS.fetch(request);
    }

    if (url.pathname === "/launcher.html") {
      return protectedPage(request, env, "player");
    }

    if (url.pathname === "/staff.html") {
      return protectedPage(request, env, "staff");
    }

    if (url.pathname === "/gerant.html") {
      return protectedPage(request, env, "manager");
    }

    return new Response("Page introuvable", { status: 404 });
  }
};


async function authStatus(request, env) {
  const cookies = parseCookies(request.headers.get("Cookie") || "");
  const signed = cookies[COOKIE_NAME];

  if (!signed) {
    return Response.json({ connected: false });
  }

  const session = await verifySession(signed, env.SESSION_SECRET);

  if (!session || session.expiresAt < Date.now()) {
    return Response.json({ connected: false });
  }

  const roles = session.roles || [];

  const isManager = roles.includes(MANAGER_ROLE);
  const isStaff = isManager || roles.includes(STAFF_ROLE);
  const isPlayer = PLAYER_ROLES.some(role => roles.includes(role));

  return Response.json({
    connected: true,
    username: session.username,
    avatarUrl: session.avatar
      ? `https://cdn.discordapp.com/avatars/${session.userId}/${session.avatar}.png?size=128`
      : null,
    access: {
      player: isPlayer,
      staff: isStaff,
      manager: isManager
    }
  });
}

async function login(url, env) {
  const state = randomToken();

  const authUrl = new URL("https://discord.com/oauth2/authorize");
  authUrl.searchParams.set("client_id", env.DISCORD_CLIENT_ID);
  authUrl.searchParams.set("redirect_uri", "https://labyrinthe-rp.ahzimus.workers.dev/auth/callback");
  authUrl.searchParams.set("response_type", "code");
  authUrl.searchParams.set("scope", "identify");
  authUrl.searchParams.set("state", state);

  return new Response(null, {
    status: 302,
    headers: {
      "Location": authUrl.toString(),
      "Set-Cookie": `oauth_state=${state}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=600`
    }
  });
}

async function callback(request, env) {
  const url = new URL(request.url);
  const code = url.searchParams.get("code");
  const state = url.searchParams.get("state");
  const cookies = parseCookies(request.headers.get("Cookie") || "");

  if (!code || !state || state !== cookies.oauth_state) {
    return new Response("Connexion refusée : vérification de sécurité invalide.", { status: 403 });
  }

  const tokenResponse = await fetch("https://discord.com/api/v10/oauth2/token", {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded"
    },
    body: new URLSearchParams({
      client_id: env.DISCORD_CLIENT_ID,
      client_secret: env.DISCORD_CLIENT_SECRET,
      grant_type: "authorization_code",
      code,
      redirect_uri: "https://labyrinthe-rp.ahzimus.workers.dev/auth/callback"
    })
  });

  if (!tokenResponse.ok) {
    return new Response("Impossible de terminer la connexion Discord.", { status: 502 });
  }

  const tokenData = await tokenResponse.json();

  const userResponse = await fetch("https://discord.com/api/v10/users/@me", {
    headers: { Authorization: `Bearer ${tokenData.access_token}` }
  });

  if (!userResponse.ok) {
    return new Response("Impossible de récupérer ton compte Discord.", { status: 502 });
  }

  const user = await userResponse.json();

  const memberResponse = await fetch(
    `https://discord.com/api/v10/guilds/${env.DISCORD_GUILD_ID}/members/${user.id}`,
    { headers: { Authorization: `Bot ${env.DISCORD_BOT_TOKEN}` } }
  );

  if (!memberResponse.ok) {
    return new Response("Tu dois être membre du serveur Discord pour accéder au site.", { status: 403 });
  }

  const member = await memberResponse.json();
  const roles = member.roles || [];

  const session = {
    userId: user.id,
    username: user.username,
    avatar: user.avatar,
    roles,
    expiresAt: Date.now() + SESSION_DURATION * 1000
  };

  const signedSession = await signSession(session, env.SESSION_SECRET);

const headers = new Headers();
headers.set("Location", "/");

headers.append(
  "Set-Cookie",
  `${COOKIE_NAME}=${signedSession}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${SESSION_DURATION}`
);

headers.append(
  "Set-Cookie",
  "oauth_state=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0"
);

return new Response(null, {
  status: 302,
  headers
});
}

async function protectedPage(request, env, required) {
  const cookies = parseCookies(request.headers.get("Cookie") || "");
  const signed = cookies[COOKIE_NAME];

  if (!signed) {
    return Response.redirect(new URL("/auth/login", request.url), 302);
  }

  const session = await verifySession(signed, env.SESSION_SECRET);

  if (!session || session.expiresAt < Date.now()) {
    return new Response("Session expirée. Reconnecte-toi.", {
      status: 401,
      headers: { "Set-Cookie": `${COOKIE_NAME}=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0` }
    });
  }

  const roles = session.roles || [];
  const isManager = roles.includes(MANAGER_ROLE);
  const isStaff = isManager || roles.includes(STAFF_ROLE);
  const isPlayer = PLAYER_ROLES.some(role => roles.includes(role));

  const allowed =
    required === "player" ? (isPlayer || isStaff) :
    required === "staff" ? isStaff :
    required === "manager" ? isManager :
    false;

  if (!allowed) {
    return new Response("Accès refusé : tu n'as pas le rôle Discord nécessaire.", { status: 403 });
  }

  return env.ASSETS.fetch(request);
}

function logout() {
  return new Response(null, {
    status: 302,
    headers: {
      "Location": "/",
      "Set-Cookie": `${COOKIE_NAME}=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0`
    }
  });
}

function parseCookies(cookieHeader) {
  return Object.fromEntries(
    cookieHeader.split(";").map(part => {
      const index = part.indexOf("=");
      return index < 0
        ? [part.trim(), ""]
        : [part.slice(0, index).trim(), part.slice(index + 1).trim()];
    })
  );
}

function randomToken() {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return Array.from(bytes, byte => byte.toString(16).padStart(2, "0")).join("");
}

async function signSession(session, secret) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );

  const data = new TextEncoder().encode(JSON.stringify(session));
  const signature = await crypto.subtle.sign("HMAC", key, data);

  return `${base64url(data)}.${base64url(new Uint8Array(signature))}`;
}

async function verifySession(value, secret) {
  try {
    const [dataPart, signaturePart] = value.split(".");
    const data = fromBase64url(dataPart);
    const signature = fromBase64url(signaturePart);

    const key = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(secret),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["verify"]
    );

    const valid = await crypto.subtle.verify(
      "HMAC",
      key,
      signature,
      data
    );

    if (!valid) return null;

    return JSON.parse(new TextDecoder().decode(data));
  } catch {
    return null;
  }
}

function base64url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64url(value) {
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = base64 + "=".repeat((4 - base64.length % 4) % 4);
  return Uint8Array.from(atob(padded), char => char.charCodeAt(0));
}
