# Baz's tools image plus the hunt's browser: browser scripting helpers, and noVNC so you can step in.
FROM baz-sandbox:dev
USER root
RUN apt-get update && apt-get install -y --no-install-recommends x11vnc novnc websockify && rm -rf /var/lib/apt/lists/*
# Pinned: browser_exec's description lists this version's helpers.
RUN uv venv -q /opt/browser && uv pip install -q --python /opt/browser/bin/python browser-harness==0.1.16
# Nothing may pop up over the page in a picture: no "Save password?", leak warning or autofill.
RUN mkdir -p /etc/chromium/policies/managed && echo '{"PasswordManagerEnabled": false, "PasswordLeakDetectionEnabled": false, "AutofillAddressEnabled": false, "AutofillCreditCardEnabled": false}' > /etc/chromium/policies/managed/baz.json
COPY hunt-browser /usr/local/bin/hunt-browser
RUN sed -i 's/\r$//' /usr/local/bin/hunt-browser && chmod 755 /usr/local/bin/hunt-browser
USER pentester
# Bulk probing goes around Caido. Wrapped here once: the base image does it at every start, by copying each tool.
RUN set -e; dir=/usr/local/baz-direct/bin; sudo mkdir -p $dir; \
    for tool in httpx katana nuclei naabu subfinder dnsx tlsx gau waybackurls waymore gospider ffuf feroxbuster gobuster \
        dirsearch kr x8 arjun gowitness getJS subjs cdncheck asnmap shortscan cewler subzy; do \
      real=$(bash -lc "type -P $tool"); \
      printf '#!/bin/sh\nexec env -u http_proxy -u https_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY -u all_proxy "%s" "$@"\n' "$real" | sudo tee $dir/$tool >/dev/null; \
    done; sudo chmod 755 $dir/*; echo "PATH=$dir:\$PATH" >> ~/.profile
RUN mkdir -p /home/pentester/browsers  # a volume: logins survive a restart
