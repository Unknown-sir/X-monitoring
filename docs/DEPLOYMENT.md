# XMonitor – Production Deployment (Ubuntu example)

## 1. One-Command Production Installer
```bash
git clone https://github.com/Unknown-sir/X-monitoring.git /opt/cloudcube
cd /opt/cloudcube
sudo bash install.sh
```

## 2. Updating from GitHub
```bash
cloudcube-update
```

## 3. Service Management
```bash
cloudcube status
cloudcube logs
cloudcube restart
```

## 4. Nginx Reverse Proxy (Optional manual setup)
```nginx
server {
    listen 80;
    server_name your-domain.com;

    location / {
        proxy_pass http://127.0.0.1:5000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```
Enable and run `certbot --nginx -d your-domain.com` (or use the built-in Owner Domain/SSL tool in `/admin_settings`).
