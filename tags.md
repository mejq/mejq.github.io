---
layout: page
title: Tags
permalink: /tags/
---

<ul>
  {% for tag in site.tags %}
    <li><a href="/tags/{{ tag[0] | slugify }}/">{{ tag[0] }}</a> ({{ tag[1].size }})</li>
  {% endfor %}
</ul>
