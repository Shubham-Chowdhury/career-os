// CareerOS trusted static ATS-friendly CV template (v1.0.0)
// Provisional default pending owner template input (OQ-05).
// All CV content is loaded strictly as structured JSON data; never evaluated.

#let data = json("data.json")
#let cfg = data.template

#let paper_name = if cfg.paper_size == "LETTER" { "us-letter" } else { "a4" }
#let bullet_char = if cfg.bullet_marker == "*" { [\*] } else { [–] }

#set document(
  title: data.contact.full_name,
  author: data.contact.full_name,
  creator: "CareerOS",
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
  fill: rgb("#111111"),
)

#set par(
  leading: (cfg.line_spacing - 1.0) * 1em + 0.35em,
  spacing: 0.45em,
)

#let format_heading(h) = {
  if cfg.heading_style == "uppercase" {
    upper(h)
  } else {
    h
  }
}

#let render_header(contact) = {
  align(left)[
    #text(size: (cfg.font_size_pt + 6.0) * 1pt, weight: "bold")[#contact.full_name]
    #if contact.headline != none and contact.headline != "" [
      \
      #text(size: (cfg.font_size_pt + 0.5) * 1pt, fill: rgb("#333333"))[#contact.headline]
    ]
    #let parts = ()
    #for em in contact.emails {
      parts.push([#em])
    }
    #if contact.phone != none and contact.phone != "" {
      parts.push([#contact.phone])
    }
    #for (label, url) in contact.links.pairs() {
      parts.push(link(url)[#label])
    }
    #if parts.len() > 0 [
      \
      #text(size: (cfg.font_size_pt - 1.0) * 1pt, fill: rgb("#333333"))[
        #parts.join("  |  ")
      ]
    ]
  ]
  v(4pt)
  line(length: 100%, stroke: 0.8pt + rgb("#222222"))
  v(4pt)
}

#render_header(data.contact)

#for sec in data.sections [
  #v(5pt)
  #text(size: (cfg.font_size_pt + 1.0) * 1pt, weight: "bold")[#format_heading(sec.heading)]
  #v(1pt)
  #line(length: 100%, stroke: 0.4pt + rgb("#888888"))
  #v(2pt)

  #for ent in sec.entries [
    #grid(
      columns: (1fr, auto),
      gutter: 8pt,
      [
        #text(weight: "bold")[#ent.title]
        #if ent.subtitle != none and ent.subtitle != "" [
          #text(fill: rgb("#333333"))[ — #ent.subtitle]
        ]
        #if ent.status_badge != none and ent.status_badge != "" [
          #text(size: (cfg.font_size_pt - 1.5) * 1pt, fill: rgb("#444444"))[
            [#ent.status_badge]
          ]
        ]
      ],
      [
        #if ent.date_range != none and ent.date_range != "" [
          #text(size: (cfg.font_size_pt - 0.5) * 1pt, fill: rgb("#444444"))[#ent.date_range]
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
      #text(size: (cfg.font_size_pt - 0.5) * 1pt, fill: rgb("#333333"))[
        #ent.tags.join(", ")
      ]
      \
    ]

    #for bul in ent.bullets [
      #pad(left: 10pt)[
        #bullet_char #h(3pt) #bul.text
      ]
    ]
    #v(3pt)
  ]
]
