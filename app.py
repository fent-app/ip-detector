"""
IP Detector Flask Application
A backend service for detecting and retrieving IP address information.
"""

from flask import Flask, request, jsonify
from flask_cors import CORS
import requests
import logging
from datetime import datetime
from functools import wraps
import os

# Initialize Flask app
app = Flask(__name__)
CORS(app)

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# Configuration
API_TIMEOUT = 10
MAX_REQUESTS_PER_MINUTE = 100
CACHE_TIMEOUT = 300  # 5 minutes


# Helper function to get client IP
def get_client_ip(request_obj):
    """
    Extract client IP address from request.
    Handles proxies and forwarded headers.
    """
    if request_obj.headers.get('X-Forwarded-For'):
        return request_obj.headers.get('X-Forwarded-For').split(',')[0].strip()
    elif request_obj.headers.get('X-Real-IP'):
        return request_obj.headers.get('X-Real-IP')
    else:
        return request_obj.remote_addr


# Helper function to validate IP address
def is_valid_ip(ip_string):
    """
    Validate if the provided string is a valid IPv4 or IPv6 address.
    """
    import ipaddress
    try:
        ipaddress.ip_address(ip_string)
        return True
    except ValueError:
        return False


# Error handler decorator
def handle_errors(f):
    """Decorator to handle common errors in API endpoints."""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        try:
            return f(*args, **kwargs)
        except requests.Timeout:
            logger.error("Request timeout while fetching IP data")
            return jsonify({
                'error': 'Service timeout',
                'message': 'IP lookup service took too long to respond'
            }), 504
        except requests.RequestException as e:
            logger.error(f"Request error: {str(e)}")
            return jsonify({
                'error': 'Service error',
                'message': 'Failed to fetch IP information'
            }), 503
        except Exception as e:
            logger.error(f"Unexpected error: {str(e)}")
            return jsonify({
                'error': 'Internal server error',
                'message': 'An unexpected error occurred'
            }), 500
    return decorated_function


# Routes

@app.route('/health', methods=['GET'])
def health_check():
    """Health check endpoint."""
    return jsonify({
        'status': 'healthy',
        'timestamp': datetime.utcnow().isoformat(),
        'service': 'IP Detector'
    }), 200


@app.route('/api/v1/detect', methods=['GET'])
@handle_errors
def detect_ip():
    """
    Detect the client's IP address.
    Returns IP information for the requesting client.
    """
    client_ip = get_client_ip(request)
    
    logger.info(f"IP detection request from: {client_ip}")
    
    return jsonify({
        'success': True,
        'ip': client_ip,
        'timestamp': datetime.utcnow().isoformat()
    }), 200


@app.route('/api/v1/lookup', methods=['POST', 'GET'])
@handle_errors
def lookup_ip():
    """
    Lookup detailed information about a specific IP address.
    Accepts IP address via query parameter or JSON body.
    """
    # Get IP from query parameter or JSON body
    ip_address = None
    
    if request.method == 'GET':
        ip_address = request.args.get('ip')
    else:  # POST
        data = request.get_json() or {}
        ip_address = data.get('ip')
    
    # Validate IP parameter
    if not ip_address:
        return jsonify({
            'error': 'Missing parameter',
            'message': 'IP address parameter is required'
        }), 400
    
    if not is_valid_ip(ip_address):
        return jsonify({
            'error': 'Invalid IP',
            'message': f'{ip_address} is not a valid IP address'
        }), 400
    
    logger.info(f"IP lookup request for: {ip_address}")
    
    try:
        # Fetch IP information from ipapi.co
        response = requests.get(
            f'https://ipapi.co/{ip_address}/json/',
            timeout=API_TIMEOUT
        )
        response.raise_for_status()
        
        ip_data = response.json()
        
        return jsonify({
            'success': True,
            'ip': ip_address,
            'data': {
                'city': ip_data.get('city'),
                'region': ip_data.get('region'),
                'country': ip_data.get('country_name'),
                'country_code': ip_data.get('country_code'),
                'latitude': ip_data.get('latitude'),
                'longitude': ip_data.get('longitude'),
                'timezone': ip_data.get('timezone'),
                'isp': ip_data.get('org'),
                'postal': ip_data.get('postal')
            },
            'timestamp': datetime.utcnow().isoformat()
        }), 200
        
    except requests.HTTPError as e:
        if response.status_code == 404:
            return jsonify({
                'error': 'Not found',
                'message': f'No information found for IP: {ip_address}'
            }), 404
        raise


@app.route('/api/v1/batch-lookup', methods=['POST'])
@handle_errors
def batch_lookup():
    """
    Batch lookup IP information for multiple addresses.
    Accepts a list of IPs in JSON body.
    """
    data = request.get_json() or {}
    ips = data.get('ips', [])
    
    if not ips:
        return jsonify({
            'error': 'Missing parameter',
            'message': 'List of IPs is required'
        }), 400
    
    if not isinstance(ips, list):
        return jsonify({
            'error': 'Invalid format',
            'message': 'IPs must be provided as a list'
        }), 400
    
    # Limit batch size to prevent abuse
    if len(ips) > 100:
        return jsonify({
            'error': 'Too many requests',
            'message': 'Maximum 100 IPs per batch'
        }), 429
    
    results = []
    errors = []
    
    for ip in ips:
        if not is_valid_ip(ip):
            errors.append({
                'ip': ip,
                'error': 'Invalid IP address'
            })
            continue
        
        try:
            response = requests.get(
                f'https://ipapi.co/{ip}/json/',
                timeout=API_TIMEOUT
            )
            response.raise_for_status()
            
            ip_data = response.json()
            
            results.append({
                'ip': ip,
                'data': {
                    'city': ip_data.get('city'),
                    'region': ip_data.get('region'),
                    'country': ip_data.get('country_name'),
                    'country_code': ip_data.get('country_code'),
                    'latitude': ip_data.get('latitude'),
                    'longitude': ip_data.get('longitude'),
                    'timezone': ip_data.get('timezone'),
                    'isp': ip_data.get('org')
                }
            })
        except Exception as e:
            logger.warning(f"Error looking up IP {ip}: {str(e)}")
            errors.append({
                'ip': ip,
                'error': 'Failed to lookup IP'
            })
    
    return jsonify({
        'success': True,
        'results': results,
        'errors': errors,
        'total': len(ips),
        'successful': len(results),
        'failed': len(errors),
        'timestamp': datetime.utcnow().isoformat()
    }), 200


@app.route('/api/v1/info', methods=['GET'])
def get_info():
    """Get API information and available endpoints."""
    return jsonify({
        'name': 'IP Detector API',
        'version': '1.0.0',
        'description': 'Backend service for detecting and analyzing IP addresses',
        'endpoints': {
            'GET /health': 'Health check endpoint',
            'GET /api/v1/detect': 'Detect client IP address',
            'GET /api/v1/lookup?ip=<ip>': 'Lookup IP information',
            'POST /api/v1/lookup': 'Lookup IP information (JSON body)',
            'POST /api/v1/batch-lookup': 'Batch lookup multiple IPs',
            'GET /api/v1/info': 'Get API information'
        }
    }), 200


# Error handlers

@app.errorhandler(404)
def not_found(error):
    """Handle 404 Not Found errors."""
    return jsonify({
        'error': 'Not found',
        'message': 'The requested endpoint does not exist'
    }), 404


@app.errorhandler(405)
def method_not_allowed(error):
    """Handle 405 Method Not Allowed errors."""
    return jsonify({
        'error': 'Method not allowed',
        'message': 'The HTTP method is not allowed for this endpoint'
    }), 405


@app.errorhandler(500)
def internal_error(error):
    """Handle 500 Internal Server Error."""
    logger.error(f"Internal server error: {str(error)}")
    return jsonify({
        'error': 'Internal server error',
        'message': 'An unexpected error occurred'
    }), 500


# Main entry point
if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    debug = os.environ.get('FLASK_ENV') == 'development'
    
    logger.info(f"Starting IP Detector Flask app on port {port}")
    app.run(
        host='0.0.0.0',
        port=port,
        debug=debug
    )
