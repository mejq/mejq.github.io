# mejq.github.io

Source of my blog. Plain Jekyll, no theme gem: the layouts in `_layouts/` and
the single stylesheet in `assets/css/main.css` are the whole design. No
JavaScript, no web fonts, no third-party requests.

## Layout

```
_layouts/     default, home, post, page, archive, tag, category
_includes/    head.html, post-list.html
_posts/       posts, one Markdown file each
assets/css/   main.css
*.md          the standalone pages (about, cv, projects, posts, tags, ...)
_config.yml   site metadata and the nav list
```

## Writing a post

Create `_posts/YYYY-MM-DD-slug.md`:

```yaml
---
title: "Post title"
date: 2026-03-13
description: One line shown under the title in the post list.
categories: [windows-security]
tags: [red-team, windows-internals]
---
```

The URL is `/posts/<slug>/` and comes from `permalink` in `_config.yml`. Don't
change that: it would break links to posts already published.

For a long post, add a table of contents by putting this right after the
opening paragraph:

```markdown
* toc
{:toc}
```

## Build

```sh
bundle install
bundle exec jekyll serve   # http://127.0.0.1:4000
bundle exec jekyll build   # output in _site/
```

Jekyll's dependencies don't compile on Ruby 4.x yet, so on a machine with a
newer Ruby, run it in a container:

```sh
podman run --rm -it -p 127.0.0.1:4000:4000 -v "$PWD":/srv:z -w /srv \
  docker.io/library/ruby:3.3-slim \
  bash -lc 'bundle install && bundle exec jekyll serve -H 0.0.0.0'
```

Pushing to `main` builds and deploys through GitHub Actions
(`.github/workflows/pages-deploy.yml`).

## License

[MIT](LICENSE).
