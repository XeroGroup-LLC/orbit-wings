#!/bin/bash

set -e

echo "Instalando la última versión de Wings personalizado..."
curl -fsSL https://raw.githubusercontent.com/XeroHost/orbit-wings/main/update_orbit.sh | FORCE=1 bash

echo "Instalando Nginx..."
apt update -y
apt install -y nginx

echo "Eliminando configuración default..."
rm -f /etc/nginx/sites-enabled/default
rm -f /etc/nginx/sites-available/default

echo "Eliminando página default..."
rm -f /var/www/html/index.nginx-debian.html

echo "Reiniciando Nginx..."
systemctl restart nginx

echo "Creando carpeta /srv/server_certs/ ..."
mkdir -p /srv/server_certs/

echo "Servidor limpio 🚀"
