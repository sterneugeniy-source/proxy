#!/usr/bin/env python3
"""
Упрощенный HTTP прокси-сервер для тестирования
"""

import socket
import threading
import urllib.request
import urllib.parse
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer


class SimpleProxyHandler(BaseHTTPRequestHandler):
    """Простой обработчик HTTP запросов"""
    
    def __init__(self, target_url, *args, **kwargs):
        self.target_url = target_url
        super().__init__(*args, **kwargs)
    
    def do_GET(self):
        self._handle_request()
    
    def do_POST(self):
        self._handle_request()
    
    def do_PUT(self):
        self._handle_request()
    
    def do_DELETE(self):
        self._handle_request()
    
    def _handle_request(self):
        print(f"[{self.command}] {self.path} от {self.client_address}")
        
        try:
            # Формируем URL
            target_url = self.target_url.rstrip('/') + self.path
            
            # Получаем заголовки (исключаем проблемные)
            headers = {}
            for header, value in self.headers.items():
                if header.lower() not in ['host', 'connection']:
                    headers[header] = value
            
            # Получаем тело запроса
            content_length = int(self.headers.get('Content-Length', 0))
            post_data = None
            if content_length > 0:
                post_data = self.rfile.read(content_length)
            
            print(f"Перенаправляем на: {target_url}")
            
            # Создаем запрос
            req = urllib.request.Request(target_url, data=post_data, headers=headers)
            req.get_method = lambda: self.command
            
            # Отправляем запрос
            with urllib.request.urlopen(req, timeout=30) as response:
                # Отправляем ответ клиенту
                self.send_response(response.getcode())
                
                # Копируем заголовки ответа
                for header, value in response.headers.items():
                    if header.lower() not in ['connection', 'transfer-encoding']:
                        self.send_header(header, value)
                self.end_headers()
                
                # Копируем тело ответа
                self.wfile.write(response.read())
                
            print(f"Ответ отправлен: {response.getcode()}")
                
        except Exception as e:
            print(f"Ошибка: {e}")
            self.send_response(500)
            self.end_headers()
            self.wfile.write(f"Proxy Error: {str(e)}".encode())
    
    def log_message(self, format, *args):
        # Отключаем стандартное логирование
        pass


def create_handler(target_url):
    def handler(*args, **kwargs):
        return SimpleProxyHandler(target_url, *args, **kwargs)
    return handler


def main():
    if len(sys.argv) != 3:
        print("Использование: python simple_proxy.py <порт> <целевой_url>")
        print("Пример: python simple_proxy.py 8080 http://httpbin.org")
        sys.exit(1)
    
    port = int(sys.argv[1])
    target_url = sys.argv[2]
    
    try:
        handler_class = create_handler(target_url)
        server = HTTPServer(('0.0.0.0', port), handler_class)
        
        print(f"Прокси запущен на порту {port}")
        print(f"Целевой URL: {target_url}")
        print("Нажмите Ctrl+C для остановки")
        
        server.serve_forever()
        
    except KeyboardInterrupt:
        print("\nОстановка...")
        server.shutdown()
    except Exception as e:
        print(f"Ошибка: {e}")


if __name__ == "__main__":
    main()
