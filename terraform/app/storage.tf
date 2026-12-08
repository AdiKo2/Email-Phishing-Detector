# How the code reaches the instances: zip it, put it in a private S3 bucket,
# and let each instance download it at boot.

locals {
  repo_root = "${path.module}/../.."

  # An allow-list: only these files can ever end up in the zip. Add a line here
  # when the app gains a file (.env, tests, state files and .git stay out).
  app_files = [
    "app.py",
    "detector.py",
    "detector_keywords.json",
    "requirements.txt",
    "schema.sql",
    "static/index.html",
  ]
}

data "archive_file" "app" {
  type             = "zip"
  output_path      = "${path.module}/.terraform/app.zip" # gitignored
  output_file_mode = "0644"                              # same zip on every machine

  dynamic "source" {
    for_each = local.app_files

    content {
      filename = source.value
      content  = file("${local.repo_root}/${source.value}")
    }
  }
}

resource "aws_s3_bucket" "app" {
  # A prefix, because bucket names are unique across all AWS accounts.
  bucket_prefix = "${local.name}-app-"
  force_destroy = true # let "terraform destroy" delete a non-empty bucket
}

resource "aws_s3_bucket_public_access_block" "app" {
  bucket = aws_s3_bucket.app.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "app" {
  bucket = aws_s3_bucket.app.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_object" "app" {
  bucket = aws_s3_bucket.app.id
  # The content hash is part of the name: new code means a new object, which
  # changes the user data, which replaces the instances.
  key    = "app-${data.archive_file.app.output_md5}.zip"
  source = data.archive_file.app.output_path
}
