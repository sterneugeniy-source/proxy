#!/usr/bin/env python3
"""
Простой HTTP прокси-сервер
Слушает HTTP запросы на указанном порту и перенаправляет их на целевой URL
"""

import socket
import threading
import urllib.request
import urllib.parse
import urllib.error
import sys
import ipaddress
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse


class ProxyHandler(BaseHTTPRequestHandler):
    """Обработчик HTTP запросов для прокси-сервера"""
    
    def __init__(self, target_url, allowed_ips, *args, **kwargs):
        self.target_url = target_url
        self.allowed_ips = allowed_ips
        super().__init__(*args, **kwargs)
    
    def do_GET(self):
        """Обработка GET запросов"""
        self._handle_request()
    
    def do_POST(self):
        """Обработка POST запросов"""
        self._handle_request()
    
    def do_PUT(self):
        """Обработка PUT запросов"""
        self._handle_request()
    
    def do_DELETE(self):
        """Обработка DELETE запросов"""
        self._handle_request()
    
    def do_HEAD(self):
        """Обработка HEAD запросов"""
        self._handle_request()
    
    def do_OPTIONS(self):
        """Обработка OPTIONS запросов"""
        self._handle_request()
    
    def _is_ip_allowed(self, client_ip):
        """Проверяет, разрешен ли IP адрес"""
        if not self.allowed_ips:
            return True  # Если список пустой, разрешаем всем
        
        try:
            client_addr = ipaddress.ip_address(client_ip)
            for allowed_ip in self.allowed_ips:
                try:
                    # Поддержка CIDR нотации
                    if '/' in allowed_ip:
                        network = ipaddress.ip_network(allowed_ip, strict=False)
                        if client_addr in network:
                            return True
                    else:
                        # Обычный IP адрес
                        if client_addr == ipaddress.ip_address(allowed_ip):
                            return True
                except ValueError:
                    continue
            return False
        except ValueError:
            return False
    
    def _handle_request(self):
        """Основная логика обработки HTTP запросов"""
        client_ip = self.client_address[0]
        print(f"Получен запрос: {self.command} {self.path} от {client_ip}")
        
        # Проверяем разрешен ли IP
        if not self._is_ip_allowed(client_ip):
            print(f"Доступ запрещен для IP: {client_ip}")
            self.send_response(403)
            self.send_header('Content-Type', 'text/plain')
            self.end_headers()
            self.wfile.write(f"Access denied for IP: {client_ip}".encode())
            return
        
        try:
            # Получаем заголовки запроса (исключаем проблемные заголовки)
            headers = {}
            for header, value in self.headers.items():
                # Исключаем заголовки, которые могут вызвать проблемы
                if header.lower() not in ['host', 'connection', 'content-encoding', 'transfer-encoding']:
                    headers[header] = value
                    print(f"Заголовок: {header} = {value}")
            
            # Получаем тело запроса для POST/PUT
            content_length = int(self.headers.get('Content-Length', 0))
            post_data = None
            if content_length > 0:
                post_data = self.rfile.read(content_length)
                print(f"Тело запроса: {post_data}")
            
            # Формируем полный URL для целевого сервера
            target_url = self.target_url.rstrip('/') + self.path
            if self.command == 'GET' and self.requestline.split()[1].startswith('/?'):
                # Сохраняем query параметры для GET запросов
                target_url = self.target_url.rstrip('/') + self.requestline.split()[1]
            
            print(f"[{self.command}] {self.path} -> {target_url}")
            
            # Создаем запрос к целевому серверу

            req = urllib.request.Request(target_url, data=post_data, headers=headers)
            req.get_method = lambda: self.command
            print(req.get_method())

            
            # Отправляем запрос
            with urllib.request.urlopen(req) as response:
                # Получаем статус код и заголовки ответа
                status_code = response.getcode()
                response_headers = response.headers
                
                # Читаем тело ответа один раз (собираем все chunks)
                response_body = response.read()
                print(f"Получен ответ: статус {status_code}, размер {len(response_body)} байт")
                
                # Отправляем статус код клиенту
                self.send_response(status_code)
                
                # Отправляем заголовки ответа, исключая Transfer-Encoding: chunked
                for header, value in response_headers.items():
                    # Пропускаем Transfer-Encoding: chunked, так как мы собираем все данные
                    if header.lower() == 'transfer-encoding' and 'chunked' in value.lower():
                        print(f"Пропускаем заголовок: {header} = {value}")
                        continue
                    
                    # Пропускаем Content-Length от оригинального ответа, так как мы его пересчитаем
                    if header.lower() == 'content-length':
                        print(f"Пропускаем оригинальный Content-Length: {value}")
                        continue
                    
                    self.send_header(header, value)
                    # Логируем важные заголовки для отладки gzip
                    if header.lower() in ['content-encoding', 'transfer-encoding', 'content-length']:
                        print(f"Заголовок ответа: {header} = {value}")
                
                # Добавляем правильный Content-Length для собранных данных
                self.send_header('Content-Length', str(len(response_body)))
                print(f"Установлен Content-Length: {len(response_body)}")
                
                self.end_headers()
                
                # Отправляем тело ответа (все данные сразу, без chunks)
                self.wfile.write(response_body)
                
        except urllib.error.HTTPError as e:
            # Обработка HTTP ошибок
            self.send_response(e.code)
            self.end_headers()
            self.wfile.write(f"HTTP Error {e.code}: {e.reason}".encode())
            
        except urllib.error.URLError as e:
            # Обработка ошибок URL
            self.send_response(502)
            self.end_headers()
            self.wfile.write(f"Proxy Error: {e.reason}".encode())
            
        except Exception as e:
            # Обработка прочих ошибок
            self.send_response(500)
            self.end_headers()
            self.wfile.write(f"Internal Server Error: {str(e)}".encode())
    
    def log_message(self, format, *args):
        """Переопределяем логирование для более читаемого вывода"""
        print(f"[{self.address_string()}] {format % args}")


def create_proxy_handler(target_url, allowed_ips):
    """Создает обработчик с привязанным целевым URL и списком разрешенных IP"""
    def handler(*args, **kwargs):
        return ProxyHandler(target_url, allowed_ips, *args, **kwargs)
    return handler


def start_proxy_server(port, target_url, allowed_ips=None):
    """Запускает прокси-сервер"""
    try:
        # Создаем обработчик с целевым URL и списком разрешенных IP
        handler_class = create_proxy_handler(target_url, allowed_ips or [])
        
        # Создаем HTTP сервер
        server = HTTPServer(('0.0.0.0', port), handler_class)
        
        print(f"Прокси-сервер запущен на порту {port}")
        print(f"Перенаправляет запросы на: {target_url}")
        if allowed_ips:
            print(f"Разрешенные IP адреса: {', '.join(allowed_ips)}")
        else:
            print("Доступ разрешен для всех IP адресов")
        print("Нажмите Ctrl+C для остановки")
        
        # Запускаем сервер
        server.serve_forever()
        
    except KeyboardInterrupt:
        print("\nОстановка сервера...")
        server.shutdown()
    except OSError as e:
        if e.errno == 10048:  # Порт уже используется
            print(f"Ошибка: Порт {port} уже используется")
        else:
            print(f"Ошибка запуска сервера: {e}")
    except Exception as e:
        print(f"Неожиданная ошибка: {e}")


def parse_allowed_ips(ip_string):
    """Парсит строку с IP адресами, разделенными запятыми"""
    if not ip_string:
        return []
    
    ips = [ip.strip() for ip in ip_string.split(',')]
    # Валидируем IP адреса
    valid_ips = []
    for ip in ips:
        try:
            if '/' in ip:
                # CIDR нотация
                ipaddress.ip_network(ip, strict=False)
            else:
                # Обычный IP
                ipaddress.ip_address(ip)
            valid_ips.append(ip)
        except ValueError:
            print(f"Предупреждение: Некорректный IP адрес '{ip}', пропускаем")
    
    return valid_ips


def main():
    """Главная функция"""
    if len(sys.argv) < 3 or len(sys.argv) > 4:
        print("Использование: python proxy_server.py <порт> <целевой_url> [разрешенные_ip]")
        print("Примеры:")
        print("  python proxy_server.py 8080 http://httpbin.org")
        print("  python proxy_server.py 8080 http://httpbin.org 192.168.1.100")
        print("  python proxy_server.py 8080 http://httpbin.org 192.168.1.0/24,10.0.0.1")
        sys.exit(1)
    
    try:
        port = int(sys.argv[1])
        target_url = sys.argv[2]
        allowed_ips_str = sys.argv[3] if len(sys.argv) == 4 else None
        
        # Проверяем корректность URL
        parsed = urlparse(target_url)
        if not parsed.scheme or not parsed.netloc:
            print("Ошибка: Некорректный URL")
            sys.exit(1)
        
        # Парсим разрешенные IP адреса
        allowed_ips = parse_allowed_ips(allowed_ips_str)
        
        start_proxy_server(port, target_url, allowed_ips)
        
    except ValueError as e:
        if "invalid literal for int()" in str(e):
            print("Ошибка: Порт должен быть числом")
        else:
            print(f"Ошибка: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
