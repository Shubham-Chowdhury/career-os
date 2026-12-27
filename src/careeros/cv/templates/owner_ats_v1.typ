// CareerOS owner-aligned production ATS CV template (v1.0.0, T-802)
// Zero hardcoded PII: all content loaded strictly from validated data.json.

#let data = json("data.json")
#let cfg = data.template

#let paper_name = if cfg.paper_size == "LETTER" { "us-letter" } else { "a4" }
#let bullet_char = if cfg.bullet_marker == "*" { [\*] } else { [•] }

#set document(
  title: data.contact.full_name,
  author: data.contact.full_name,
)

#set page(
  paper: paper_name,
  margin: (
    top: cfg.margin_mm * 1mm,
    bottom: cfg.margin_mm * 1mm,
    left: cfg.margin_mm * 1mm,
    right: cfg.margin_mm * 1mm,
  ),
)

#set text(
  font: cfg.font_family,
  size: cfg.font_size_pt * 1pt,
  fill: rgb("#141414"),
)

#set par(
  leading: (cfg.line_spacing - 1.0) * 1em + 0.32em,
  spacing: 0.42em,
)

#let format_heading(h) = {
  if cfg.heading_style == "uppercase" {
    upper(h)
  } else {
    h
  }
}

#let render_header(contact) = {
  let parts = ()
  for em in contact.emails {
    parts.push([#em])
  }
  if contact.phone != none and contact.phone != "" {
    parts.push([#contact.phone])
  }
  for (label, url) in contact.links.pairs() {
    parts.push(link(url)[#label])
  }
  align(left)[
    #text(size: (cfg.font_size_pt + 6.5) * 1pt, weight: "bold")[#contact.full_name]
    #if contact.headline != none and contact.headline != "" [
      \
      #text(size: (cfg.font_size_pt + 0.5) * 1pt, fill: rgb("#2b2b2b"))[#contact.headline]
    ]
    #if parts.len() > 0 [
      \
      #text(size: (cfg.font_size_pt - 1.0) * 1pt, fill: rgb("#2b2b2b"))[
        #parts.join("  |  ")
      ]
    ]
  ]
  v(3pt)
  line(length: 100%, stroke: 1.0pt + rgb("#1f2937"))
  v(4pt)
}

#render_header(data.contact)

#for sec in data.sections [
  #v(5pt)
  #text(size: (cfg.font_size_pt + 1.0) * 1pt, weight: "bold", fill: rgb("#111827"))[
    #format_heading(sec.heading)
  ]
  #v(1pt)
  #line(length: 100%, stroke: 0.5pt + rgb("#9ca3af"))
  #v(2pt)

  #for ent in sec.entries [
    #grid(
      columns: (1fr, auto),
      gutter: 8pt,
      [
        #text(weight: "bold")[#ent.title]
        #if ent.subtitle != none and ent.subtitle != "" [
          #text(fill: rgb("#374151"))[ — #ent.subtitle]
        ]
        #if ent.status_badge != none and ent.status_badge != "" [
          #text(size: (cfg.font_size_pt - 1.5) * 1pt, fill: rgb("#4b5563"))[
            [#ent.status_badge]
          ]
        ]
      ],
      [
        #if ent.date_range != none and ent.date_range != "" [
          #text(size: (cfg.font_size_pt - 0.5) * 1pt, fill: rgb("#4b5563"))[#ent.date_range]
        ]
      ],
    )

    #if ent.url != none and ent.url != "" [
      #text(size: (cfg.font_size_pt - 1.0) * 1pt)[#link(ent.url)[#ent.url]]
      #for extra in ent.extra_urls [
        #text(size: (cfg.font_size_pt - 1.0) * 1pt)[  |  #link(extra)[#extra]]
      ]
      \
    ]

    #if ent.description != none and ent.description != "" [
      #ent.description
      \
    ]

    #if ent.tags.len() > 0 [
      #text(size: (cfg.font_size_pt - 0.5) * 1pt, fill: rgb("#374151"))[
        #ent.tags.join(" · ")
      ]
      \
    ]

    #for bul in ent.bullets [
      #pad(left: 10pt, top: 1pt, bottom: 1pt)[
        #bullet_char #bul.text
      ]
    ]
    #v(2pt)
  ]
]
