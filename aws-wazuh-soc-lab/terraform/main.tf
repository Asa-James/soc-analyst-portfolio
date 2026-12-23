terraform {
  required_version = ">= 1.5.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = var.aws_region
}

data "aws_ami" "ubuntu_2404" {
  most_recent = true
  owners      = ["099720109477"]
  filter {
    name   = "name"
    values = ["ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24.04-amd64-server-*"]
  }
}

data "aws_ami" "windows_2022" {
  most_recent = true
  owners      = ["801119661308"]
  filter {
    name   = "name"
    values = ["Windows_Server-2022-English-Full-Base-*"]
  }
}

resource "aws_vpc" "soc_lab" {
  cidr_block           = "10.10.0.0/16"
  enable_dns_hostnames = true
  enable_dns_support   = true
  tags                 = { Name = "soc-lab-vpc", Project = "aws-wazuh-soc-lab" }
}

resource "aws_internet_gateway" "igw" {
  vpc_id = aws_vpc.soc_lab.id
  tags   = { Name = "soc-lab-igw" }
}

resource "aws_subnet" "public_subnet" {
  vpc_id                  = aws_vpc.soc_lab.id
  cidr_block              = "10.10.1.0/24"
  map_public_ip_on_launch = true
  tags                    = { Name = "soc-lab-public-subnet" }
}

resource "aws_route_table" "public_rt" {
  vpc_id = aws_vpc.soc_lab.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.igw.id
  }
  tags = { Name = "soc-lab-public-rt" }
}

resource "aws_route_table_association" "public_subnet" {
  subnet_id      = aws_subnet.public_subnet.id
  route_table_id = aws_route_table.public_rt.id
}

resource "aws_security_group" "wazuh_sg" {
  name        = "wazuh-server-sg"
  description = "Wazuh Server Security Group"
  vpc_id      = aws_vpc.soc_lab.id

  ingress {
    description = "Wazuh Dashboard HTTPS"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = var.allowed_ips
  }
  ingress {
    description = "SSH Admin"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = var.allowed_ips
  }
  ingress {
    description = "Wazuh 5.x Agent HTTPS"
    from_port   = 1517
    to_port     = 1517
    protocol    = "tcp"
    cidr_blocks = [aws_subnet.public_subnet.cidr_block]
  }
  egress {
    description = "Allow all outbound traffic"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_security_group" "windows_sg" {
  name        = "windows-target-sg"
  description = "Windows Target Security Group"
  vpc_id      = aws_vpc.soc_lab.id

  ingress {
    description = "RDP from allowed IPs"
    from_port   = 3389
    to_port     = 3389
    protocol    = "tcp"
    cidr_blocks = var.allowed_ips
  }
  egress {
    description = "Allow all outbound traffic"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

}

resource "aws_security_group" "linux_sg" {
  name        = "linux-target-sg"
  description = "Linux Target Security Group"
  vpc_id      = aws_vpc.soc_lab.id

  ingress {
    description = "SSH from allowed IPs"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = var.allowed_ips
  }
  egress {
    description = "Allow all outbound traffic"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_instance" "wazuh_server" {
  ami                    = data.aws_ami.ubuntu_2404.id
  instance_type          = var.wazuh_instance_type
  subnet_id              = aws_subnet.public_subnet.id
  vpc_security_group_ids = [aws_security_group.wazuh_sg.id]
  key_name               = var.key_name
  root_block_device {
    volume_type           = "gp3"
    volume_size           = 50
    delete_on_termination = true
  }
  tags = { Name = "wazuh-server", Role = "SIEM" }
}
resource "aws_instance" "win_target" {
  ami                    = data.aws_ami.windows_2022.id
  instance_type          = var.windows_instance_type
  subnet_id              = aws_subnet.public_subnet.id
  vpc_security_group_ids = [aws_security_group.windows_sg.id]
  key_name               = var.key_name
  root_block_device {
    volume_type           = "gp3"
    volume_size           = 30
    delete_on_termination = true
  }
  tags = { Name = "win-target-01", Role = "Victim-Windows" }
}

resource "aws_instance" "linux_target" {
  ami                    = data.aws_ami.ubuntu_2404.id
  instance_type          = var.linux_instance_type
  subnet_id              = aws_subnet.public_subnet.id
  vpc_security_group_ids = [aws_security_group.linux_sg.id]
  key_name               = var.key_name
  root_block_device {
    volume_type           = "gp3"
    volume_size           = 20
    delete_on_termination = true
  }
  tags = { Name = "ubuntu-target-02", Role = "Victim-Linux" }
}