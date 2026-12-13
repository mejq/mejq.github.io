---
layout: page
title: Categories
permalink: /categories/
---

<ul>
  {% for cat in site.categories %}
    <li><a href="/categories/{{ cat[0] | slugify }}/">{{ cat[0] }}</a> ({{ cat[1].size }})</li>
  {% endfor %}
</ul>
