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
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse


class ProxyHandler(BaseHTTPRequestHandler):
    """Обработчик HTTP запросов для прокси-сервера"""
    
    def __init__(self, target_url, *args, **kwargs):
        self.target_url = target_url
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
    
    def _handle_request(self):
        """Основная логика обработки HTTP запросов"""
        print(f"Получен запрос: {self.command} {self.path} от {self.client_address}")
        try:
            # Получаем заголовки запроса (исключаем проблемные заголовки)
            headers = {}
            for header, value in self.headers.items():
                # Исключаем заголовки, которые могут вызвать проблемы
                if header.lower() not in ['host', 'connection', 'content-encoding', 'transfer-encoding']:
                    headers[header] = value
            
            # Получаем тело запроса для POST/PUT
            content_length = int(self.headers.get('Content-Length', 0))
            post_data = None
            if content_length > 0:
                post_data = self.rfile.read(content_length)
            
            # Формируем полный URL для целевого сервера
            target_url = self.target_url.rstrip('/') + self.path
            if self.command == 'GET' and self.requestline.split()[1].startswith('/?'):
                # Сохраняем query параметры для GET запросов
                target_url = self.target_url.rstrip('/') + self.requestline.split()[1]
            
            print(f"[{self.command}] {self.path} -> {target_url}")
            
            # Создаем запрос к целевому серверу
            req = urllib.request.Request(target_url, data=post_data, headers=headers)
            req.get_method = lambda: self.command
            
            # Отправляем запрос
            with urllib.request.urlopen(req) as response:
                # Получаем статус код и заголовки ответа
                status_code = response.getcode()
                response_headers = response.headers
                
                # Отправляем статус код клиенту
                self.send_response(status_code)
                
                # Отправляем заголовки ответа
                for header, value in response_headers.items():
                    self.send_header(header, value)
                self.end_headers()
                
                # Отправляем тело ответа
                self.wfile.write(response.read())
                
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


def create_proxy_handler(target_url):
    """Создает обработчик с привязанным целевым URL"""
    def handler(*args, **kwargs):
        return ProxyHandler(target_url, *args, **kwargs)
    return handler


def start_proxy_server(port, target_url):
    """Запускает прокси-сервер"""
    try:
        # Создаем обработчик с целевым URL
        handler_class = create_proxy_handler(target_url)
        
        # Создаем HTTP сервер
        server = HTTPServer(('0.0.0.0', port), handler_class)
        
        print(f"Прокси-сервер запущен на порту {port}")
        print(f"Перенаправляет запросы на: {target_url}")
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


def main():
    """Главная функция"""
    if len(sys.argv) != 3:
        print("Использование: python proxy_server.py <порт> <целевой_url>")
        print("Пример: python proxy_server.py 8080 http://httpbin.org")
        sys.exit(1)
    
    try:
        port = int(sys.argv[1])
        target_url = sys.argv[2]
        
        # Проверяем корректность URL
        parsed = urlparse(target_url)
        if not parsed.scheme or not parsed.netloc:
            print("Ошибка: Некорректный URL")
            sys.exit(1)
        
        start_proxy_server(port, target_url)
        
    except ValueError:
        print("Ошибка: Порт должен быть числом")
        sys.exit(1)


if __name__ == "__main__":
    main()
