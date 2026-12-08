# PostgreSQL on RDS: single-AZ for budget reasons (Multi-AZ in production).

# The database security group. It has no rules here on purpose: the one rule
# it needs (5432 from the app instances) is created by the app stack, next to
# the security group it refers to. No egress rules: replies are allowed anyway.
resource "aws_security_group" "db" {
  name        = "${var.project_name}-db-sg"
  description = "Database: PostgreSQL from the app instances only"
  vpc_id      = aws_vpc.main.id

  tags = { Name = "${var.project_name}-db-sg" }
}

# RDS requires subnets in two zones, even for a single-AZ database.
resource "aws_db_subnet_group" "main" {
  name       = "${var.project_name}-db"
  subnet_ids = aws_subnet.db[*].id
}

resource "aws_db_instance" "main" {
  identifier     = "${var.project_name}-db"
  engine         = "postgres"
  engine_version = "16"
  instance_class = "db.t4g.micro"

  allocated_storage = 20
  storage_type      = "gp3"
  storage_encrypted = true

  db_name  = "phishing"
  username = "phishing_admin"
  # RDS generates the password and keeps it in Secrets Manager. Nobody sees it,
  # and it is not in this code or in the Terraform state.
  manage_master_user_password = true

  db_subnet_group_name   = aws_db_subnet_group.main.name
  vpc_security_group_ids = [aws_security_group.db.id]
  publicly_accessible    = false
  multi_az               = false

  backup_retention_period = 1

  # Demo settings, so "terraform destroy" removes everything.
  deletion_protection      = false
  skip_final_snapshot      = true
  delete_automated_backups = true
}
