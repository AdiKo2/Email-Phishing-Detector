# CloudFront in front of the load balancer: HTTPS with AWS's certificate on
# <id>.cloudfront.net (no domain needed), so the login is not sent in clear.
# CloudFront reaches the load balancer over HTTP 80 with a secret header; the
# load balancer refuses everything else (alb.tf, security.tf).

# Shared secret between CloudFront and the load balancer. Lives in the local
# state only. No special characters, so it is safe in a header.
resource "random_password" "origin_secret" {
  length  = 32
  special = false
}

# Forward everything the viewer sent except Host (the load balancer keeps its own).
data "aws_cloudfront_origin_request_policy" "all_viewer_except_host" {
  name = "Managed-AllViewerExceptHostHeader"
}

# Caching is effectively off, but the cache policy is custom. CloudFront drops
# the Authorization header unless it is part of the cache key, and the managed
# CachingDisabled policy cannot hold headers. With max TTL 1 and the app's
# "Cache-Control: no-store" on every response, nothing is stored.
# https://repost.aws/knowledge-center/cloudfront-authorization-header
resource "aws_cloudfront_cache_policy" "login" {
  name        = "${local.name}-login"
  min_ttl     = 0
  default_ttl = 0
  max_ttl     = 1

  parameters_in_cache_key_and_forwarded_to_origin {
    headers_config {
      header_behavior = "whitelist"
      headers {
        items = ["Authorization"]
      }
    }
    cookies_config {
      cookie_behavior = "none"
    }
    query_strings_config {
      query_string_behavior = "none"
    }
  }
}

resource "aws_cloudfront_distribution" "app" {
  enabled     = true
  comment     = local.name
  price_class = "PriceClass_100"

  origin {
    origin_id   = "alb"
    domain_name = aws_lb.app.dns_name

    custom_origin_config {
      http_port              = 80
      https_port             = 443
      origin_protocol_policy = "http-only"
      origin_ssl_protocols   = ["TLSv1.2"] # required by the schema, unused over HTTP
    }

    custom_header {
      name  = "X-Origin-Verify"
      value = random_password.origin_secret.result
    }
  }

  default_cache_behavior {
    target_origin_id       = "alb"
    viewer_protocol_policy = "redirect-to-https"
    allowed_methods        = ["GET", "HEAD", "OPTIONS", "PUT", "POST", "PATCH", "DELETE"]
    cached_methods         = ["GET", "HEAD"]

    cache_policy_id          = aws_cloudfront_cache_policy.login.id
    origin_request_policy_id = data.aws_cloudfront_origin_request_policy.all_viewer_except_host.id
  }

  # By default CloudFront caches origin errors for 10 s, so a 502/503 while the
  # load balancer boots or fails over would stick. Do not cache them.
  dynamic "custom_error_response" {
    for_each = [500, 502, 503, 504]
    content {
      error_code            = custom_error_response.value
      error_caching_min_ttl = 0
    }
  }

  restrictions {
    geo_restriction {
      restriction_type = "none"
    }
  }

  viewer_certificate {
    cloudfront_default_certificate = true
  }
}
