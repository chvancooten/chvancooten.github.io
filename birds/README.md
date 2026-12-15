# Drift

[birds.casvancooten.com](https://birds.casvancooten.com/) is a standalone static site. Hugo and the GitHub Pages deployment for casvancooten.com do not publish this directory. The deployable files live in `site/`. Keep the paintings next to the JavaScript modules that load them.

For local development run `python3 -m http.server 8080 --directory birds/site` from the repository root and visit http://localhost:8080/. Move through the ink to lift it, tap the finished page to release the flock, or press Space to pause. Reduced motion starts on a finished page. A tap advances to another bird.

## Cloudflare deployment

After this directory lands on main, use the Cloudflare account with the active casvancooten.com zone. In **Workers & Pages → Create application → GitHub**, select `chvancooten/chvancooten.github.io`. Configure [Workers Builds](https://developers.cloudflare.com/workers/ci-cd/builds/configuration/) as follows.

| Setting | Value |
| --- | --- |
| Worker name | `drift-birds` |
| Production branch | `main` |
| Root directory | `birds` |
| Build command | Leave blank |
| Deploy command | `npx --yes wrangler@4.173.1 deploy` |
| Non-production branch builds | Off |

Deploy, then optionally set the [build watch paths](https://developers.cloudflare.com/workers/ci-cd/builds/build-watch-paths/) include rule to `birds/*` so blog-only commits do not redeploy the artwork.

Wrangler uploads only `site/` and registers the [custom domain](https://developers.cloudflare.com/workers/configuration/routing/custom-domains/) declared in `wrangler.jsonc`. Cloudflare creates the DNS record and provisions HTTPS. Leave the hostname free of manual DNS records. If a record already exists, check what it serves before changing it.

After deployment, check the hostname under **Settings → Domains & Routes**. Visit the HTTPS URL and watch a complete 30-second cycle. The first bird is random. The names are handwritten captions, with no microphone access or live sightings feed.
