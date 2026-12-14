// SPDX-License-Identifier: Apache-2.0
// Ready examples for the converter page. Labels are in the dictionaries (examples.<id>), rules texts are not translated.

import type { Direction } from './engine'

export interface Example {
  id: string
  direction: Direction
  text: string
}

export const EXAMPLES: Example[] = [
  {
    id: 'wordpress',
    direction: 'apache2nginx',
    text: `# BEGIN WordPress
<IfModule mod_rewrite.c>
RewriteEngine On
RewriteRule .* - [E=HTTP_AUTHORIZATION:%{HTTP:Authorization}]
RewriteBase /
RewriteRule ^index\\.php$ - [L]
RewriteCond %{REQUEST_FILENAME} !-f
RewriteCond %{REQUEST_FILENAME} !-d
RewriteRule . /index.php [L]
</IfModule>
# END WordPress
`,
  },
  {
    id: 'laravel',
    direction: 'apache2nginx',
    text: `<IfModule mod_rewrite.c>
    <IfModule mod_negotiation.c>
        Options -MultiViews -Indexes
    </IfModule>

    RewriteEngine On

    # Handle Authorization Header
    RewriteCond %{HTTP:Authorization} .
    RewriteRule .* - [E=HTTP_AUTHORIZATION:%{HTTP:Authorization}]

    # Redirect Trailing Slashes If Not A Folder...
    RewriteCond %{REQUEST_FILENAME} !-d
    RewriteCond %{REQUEST_URI} (.+)/$
    RewriteRule ^ %1 [L,R=301]

    # Send Requests To Front Controller...
    RewriteCond %{REQUEST_FILENAME} !-d
    RewriteCond %{REQUEST_FILENAME} !-f
    RewriteRule ^ index.php [L]
</IfModule>
`,
  },
  {
    id: 'redirects',
    direction: 'apache2nginx',
    text: `RewriteEngine On

# http -> https
RewriteCond %{HTTPS} off
RewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [L,R=301]

# www.example.com -> example.com
RewriteCond %{HTTP_HOST} ^www\\.(.+)$ [NC]
RewriteRule ^ https://%1%{REQUEST_URI} [L,R=301]

# Moved pages
Redirect 301 /old-page.html /new-page/
Redirect 302 /sale /offers/winter/
RedirectMatch 301 ^/blog/(\\d{4})/(.*)$ /news/$2
`,
  },
  {
    id: 'deny',
    direction: 'apache2nginx',
    text: `# No directory listings
Options -Indexes

# Hide config, logs and dumps
<FilesMatch "\\.(env|ini|log|sql|bak)$">
    Require all denied
</FilesMatch>

<Files "wp-config.php">
    Require all denied
</Files>

# Admin script only from the office network
<Files "admin.php">
    Require ip 203.0.113.0/24
</Files>

# Forbid service directories
RewriteEngine On
RewriteRule ^(\\.git|vendor)/ - [F]
`,
  },
  {
    id: 'cache',
    direction: 'apache2nginx',
    text: `<IfModule mod_expires.c>
    ExpiresActive On
    ExpiresDefault "access plus 1 hour"
    ExpiresByType image/webp "access plus 1 year"
    ExpiresByType image/png "access plus 1 year"
    ExpiresByType text/css "access plus 1 month"
    ExpiresByType application/javascript "access plus 1 month"
</IfModule>

<IfModule mod_headers.c>
    <FilesMatch "\\.(woff2?|ttf)$">
        Header set Cache-Control "public, max-age=31536000, immutable"
    </FilesMatch>
    Header always set X-Content-Type-Options "nosniff"
</IfModule>

FileETag None
`,
  },
  {
    id: 'wordpress',
    direction: 'nginx2apache',
    text: `location / {
    try_files $uri $uri/ /index.php?$args;
}
`,
  },
  {
    id: 'laravel',
    direction: 'nginx2apache',
    text: `location / {
    try_files $uri $uri/ /index.php?$query_string;
}

location ~ /\\.(?!well-known).* {
    deny all;
}
`,
  },
  {
    id: 'redirects',
    direction: 'nginx2apache',
    text: `# www.example.com -> example.com
if ($host ~* ^www\\.(.+)$) {
    return 301 https://$1$request_uri;
}

# Moved pages
rewrite ^/old-page\\.html$ /new-page/ permanent;
location = /sale {
    return 302 /offers/winter/;
}
rewrite ^/blog/\\d{4}/(.*)$ /news/$1 permanent;
`,
  },
  {
    id: 'deny',
    direction: 'nginx2apache',
    text: `# Hide config, logs and dumps
location ~ \\.(env|ini|log|sql|bak)$ {
    deny all;
}

# Admin area only from the office network
location ^~ /admin/ {
    allow 203.0.113.0/24;
    deny all;
}
`,
  },
  {
    id: 'cache',
    direction: 'nginx2apache',
    text: `location ~* \\.(webp|avif|png|jpe?g|gif|svg)$ {
    expires 1y;
}

location ~* \\.(css|js)$ {
    expires 30d;
    add_header Cache-Control "public";
}

add_header X-Content-Type-Options "nosniff" always;
`,
  },
]

export function examplesFor(direction: Direction): Example[] {
  return EXAMPLES.filter((e) => e.direction === direction)
}
