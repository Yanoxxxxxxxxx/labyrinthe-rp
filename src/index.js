export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === "/") {
      return env.ASSETS.fetch(request);
    }

    if (url.pathname === "/auth/login") {
      return new Response(
        "La connexion Discord sera bientôt disponible.",
        { headers: { "Content-Type": "text/plain; charset=utf-8" } }
      );
    }

    return new Response("Page introuvable", { status: 404 });
  }
};
