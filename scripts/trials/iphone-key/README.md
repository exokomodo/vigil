# Trial: Does a Key Stay on an iPhone?

This is a small page for one question of [#270](https://github.com/exokomodo/vigil/issues/270): if an ally's iPhone
makes a signing key that cannot be copied out, is the key still there later? It is **not part of Vigil**. Nothing links
to it or installs it. The steps for the person with the iPhone, and the table for the results, are in
[#768](https://github.com/exokomodo/vigil/issues/768).

**No iPhone has seen it yet.** It was tried in Chromium only.

The page makes an Ed25519 key with the browser's own WebCrypto and keeps it in IndexedDB. Each time you look at it, it
signs a test text with the stored key and checks the signature. It sends nothing anywhere. The web server that hands out
the page sees that somebody opened it, as with any page.

## What it says

| The page says | Meaning |
| --- | --- |
| The key is here and works | The key was found, and it signed the test text |
| A key is stored, but it does NOT work | Something was found, but the browser cannot use it |
| The key is GONE | There is no key, but a separate note says that there was one |
| No key, and no note of one | You never made one here, **or the key and the note are both gone**. The page cannot tell, so write down each time what you did |
| No key. You deleted it | You used the button |
| Unknown | The browser could not look. The key may still be there |

- **The note** is in `localStorage`, outside the database of the key. Safari can delete both at the same time.
- **The key number** is made from the public half of the key. Safari and the home screen show the same number only if
  they have the same key.
- **The iOS version is wrong from iOS 26 on.** Safari
  [no longer tells websites](https://webkit.org/blog/17333/webkit-features-in-safari-26-0/) the true one. Look in
  Settings, General, About.
- **Safari and a browser inside another app**, such as a mail app, look the same to the page. If there is a button to
  close the page, or to open it in Safari, it was inside the app.

## Put it on your server

An iPhone gives keys only to pages with HTTPS and a certificate that it trusts. The simplest way is the HTTPS that your
[Vigil server](../../../docs/self-hosting.md#2-put-https-in-front) already has: the web server in front hands out two more
files, and Vigil itself does not change.

Everybody who knows the address can open the page while it is there. It has the same address as your console, so a script
in it could read what the console keeps in the browser. Use only the two files from this directory, and take them away
after the trial.

In a checkout of this repository, on the server:

```sh
sudo install -D -m 0644 -t /var/www/iphone-key \
  scripts/trials/iphone-key/index.html scripts/trials/iphone-key/manifest.json
```

**With Caddy**, add this to `/etc/caddy/Caddyfile`, above the line with `reverse_proxy`:

```caddyfile
    handle_path /iphone-key/* {
        root * /var/www/iphone-key
        file_server
    }
```

```sh
sudo caddy validate --config /etc/caddy/Caddyfile
sudo systemctl reload caddy
```

**With nginx**, add this to `/etc/nginx/sites-available/vigil`, above the line with `location / {`:

```nginx
    location /iphone-key/ {
        alias /var/www/iphone-key/;
    }
```

```sh
sudo nginx -t
sudo systemctl reload nginx
```

Then open `https://vigil.example.org/iphone-key/` with your own domain. The slash at the end is needed.

## Take it away again

1. On the iPhone, tap **Delete the key** in Safari and in the page on the home screen. Then delete the icon.
2. On the server, delete the lines that you added, and check and reload Caddy or nginx as above.
3. Delete the two files:

   ```sh
   sudo rm -r /var/www/iphone-key
   ```

The address should now answer with an error.

## Look at it on a computer

A browser also offers keys to a page from the computer itself, without HTTPS:

```sh
python3 -m http.server --bind 127.0.0.1 --directory scripts/trials/iphone-key 8000
```

Open `http://127.0.0.1:8000/`. This shows how the page works, and nothing about an iPhone.
