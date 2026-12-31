# Baz's tools image plus the hunt's browser: browser scripting helpers, and noVNC so you can step in.
FROM baz-sandbox:dev
USER root
RUN apt-get update && apt-get install -y --no-install-recommends x11vnc novnc websockify && rm -rf /var/lib/apt/lists/*
# Pinned: browser_exec's description lists this version's helpers.
RUN uv venv -q /opt/browser && uv pip install -q --python /opt/browser/bin/python browser-harness==0.1.16
# GitHub Actions scanner, pinned by hash; agents run it offline.
RUN echo 'zizmor==1.33.1 --hash=sha256:49eb92a95347e7da58c3123e4d5b297dbb6fe8ecc328e9db68df14c08e25e151' > /tmp/z.txt \
 && uv venv -q /opt/zizmor && uv pip install -q --python /opt/zizmor/bin/python --require-hashes -r /tmp/z.txt \
 && ln -s /opt/zizmor/bin/zizmor /usr/local/bin/zizmor && rm /tmp/z.txt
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
COPY fuzz-inputs /usr/local/bin/fuzz-inputs
RUN sudo sed -i 's/\r$//' /usr/local/bin/fuzz-inputs && sudo chmod 755 /usr/local/bin/fuzz-inputs
