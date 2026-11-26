Case inputs for traceCORE
=========================
Put the inputs for your case in this folder. Every file starts empty (lines starting with # are examples and are ignored).

  bank-sessions.csv     the bank or provider sign-in log (time, IP, what happened), transcribed from screenshots or an export
  known-locations.csv   your own public IP addresses and what they are (office, home)
  known-values.csv      phone numbers, IPs and accounts you already know (Trusted / Ours / Attacker / Suspicious / Unknown)
  statements.csv        what people say happened, with times; shown as blue rows on the timeline
  usage-claimed-schedule-TEMPLATE.csv  a claimed work schedule to compare with the computer's own records
  usage-site-categories.csv            how websites are grouped in the usage timeline
  v7-support-dates.csv                 Windows and Office end-of-support dates used by the IT health check

Check every row you rely on against the original record. traceCORE never changes the files you give it.
