// server.js
require('dotenv').config();
const express = require('express');
const mysql = require('mysql2/promise');
const cors = require('cors');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const multer = require('multer');

// ส่วนใหม่สำหรับ Socket.IO
const http = require('http');
const { Server } = require('socket.io');

// สร้าง Secret Key สำหรับ JWT
const JWT_SECRET = process.env.JWT_SECRET || 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJmcmVzaCI6ZmFsc2UsImlhdCI6MTc1NTI0Nzk2NSwianRpIjoiNTk1ZDFjMzQtY2MzYS00N2FkLWE5YTQtZjk3N2IyYTE3MjE5IiwidHlwZSI6ImFjY2VzcyIsInN1YiI6eyJpZCI6MywidXNlcm5hbWUiOiJhZG1pbjIiLCJyb2xlIjoidXNlciJ9LCJuYmYiOjE3NTUyNDc5NjUsImNzcmYiOiI3MTlmMDIzNy05NGQ0LTRkYTYtYTkyYi0yNmUyNWQ0MDRhNzUiLCJleHAiOjE3NTUyNDg4NjV9.NdZihAfOzLl4PiojLInlDF3gkjCo_BdIgSUFkD7S1bE';

const app = express();
const server = http.createServer(app);
const io = new Server(server, {
  cors: {
    origin: "http://localhost:3000",
    methods: ["GET", "POST", "PUT", "DELETE"]
  }
});
const port = process.env.PORT || 5000;

app.use(cors());
app.use(express.json());
app.use('/uploads', express.static('uploads'));

const pool = mysql.createPool({
  host: process.env.DB_HOST,
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  database: process.env.DB_DATABASE,
  waitForConnections: true,
  connectionLimit: 10,
  queueLimit: 0
});

pool.getConnection()
  .then(connection => {
    console.log('Connected to MySQL database! ✅');
    connection.release();
  })
  .catch(err => {
    console.error('Failed to connect to MySQL:', err);
  });

// Middleware สำหรับตรวจสอบ Token
function authenticateToken(req, res, next) {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];

  if (!token) return res.sendStatus(401); // Unauthorized

  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err) return res.sendStatus(403); // Forbidden
    req.user = user;
    next();
  });
}

// Middleware สำหรับตรวจสอบสิทธิ์ผู้ใช้งาน (Authorization)
function authorizeRole(roles) {
  return (req, res, next) => {
    if (!req.user || !roles.includes(req.user.role)) {
      return res.status(403).json({ message: 'Forbidden: You do not have the required permissions.' });
    }
    next();
  };
}

// ตั้งค่า Multer สำหรับการจัดเก็บไฟล์
const storage = multer.diskStorage({
  destination: (req, file, cb) => {
    cb(null, 'uploads/'); // โฟลเดอร์ที่ใช้เก็บไฟล์
  },
  filename: (req, file, cb) => {
    cb(null, Date.now() + '-' + file.originalname); // สร้างชื่อไฟล์ที่ไม่ซ้ำกัน
  }
});
const upload = multer({ storage: storage });

app.get('/', (req, res) => {
  res.send('Repair System Backend is running!');
});

// ฟังก์ชันสำหรับบันทึก Log
async function logAction(user_id, repair_id, action) {
  try {
    await pool.execute(
      'INSERT INTO logs (user_id, repair_id, action) VALUES (?, ?, ?)',
      [user_id, repair_id, action]
    );
  } catch (error) {
    console.error('Error logging action:', error);
  }
}

// Endpoint สำหรับลงทะเบียนผู้ใช้งาน
app.post('/api/auth/register', async (req, res) => {
  const { username, password, role, email } = req.body;
  try {
    const hashedPassword = await bcrypt.hash(password, 10);
    const [result] = await pool.execute(
      'INSERT INTO users (username, password, role, email) VALUES (?, ?, ?, ?)',
      [username, hashedPassword, role, email]
    );
    res.status(201).json({ message: 'User registered successfully!', userId: result.insertId });
  } catch (error) {
    console.error('Error registering user:', error);
    res.status(500).json({ message: 'Internal Server Error' });
  }
});

// Endpoint สำหรับเข้าสู่ระบบ
app.post('/api/auth/login', async (req, res) => {
  const { username, password } = req.body;
  try {
    const [rows] = await pool.execute('SELECT * FROM users WHERE username = ?', [username]);
    const user = rows[0];

    if (!user || !(await bcrypt.compare(password, user.password))) {
      return res.status(401).json({ message: 'Invalid credentials.' });
    }

    const token = jwt.sign({ id: user.user_id, role: user.role }, JWT_SECRET, { expiresIn: '1h' });
    res.status(200).json({ message: 'Login successful!', token });
  } catch (error) {
    console.error('Error logging in:', error);
    res.status(500).json({ message: 'Internal Server Error' });
  }
});

// Endpoint สำหรับอัปโหลดรูปภาพ (ก่อนการแจ้งซ่อม)
app.post('/api/images/upload', authenticateToken, upload.array('images', 10), (req, res) => {
  try {
    if (!req.files || req.files.length === 0) {
      return res.status(400).json({ message: 'No files uploaded.' });
    }
    const urls = req.files.map(file => `/uploads/${file.filename}`);
    res.status(200).json({ urls });
  } catch (error) {
    console.error('Error uploading files:', error);
    res.status(500).json({ message: 'Internal Server Error' });
  }
});


app.post('/api/repairs', authenticateToken, async (req, res) => {
  const { reporter_id, title, description, device_id, imageUrls } = req.body;

  // ตรวจสอบข้อมูลที่จำเป็น
  if (!reporter_id || !title || !description || !device_id) {
    return res.status(400).json({ message: 'Please provide all required fields.' });
  }

  try {
    const [result] = await pool.execute(
      'INSERT INTO repairs (reporter_id, title, description, device_id) VALUES (?, ?, ?, ?)',
      [reporter_id, title, description, device_id]
    );
    const repairId = result.insertId;
    // บันทึกแต่ละ URL ลงในตาราง images

    // บันทึกแต่ละ URL ลงในตาราง images
    if (imageUrls && imageUrls.length > 0) {
      const imagePromises = imageUrls.map(url =>
        pool.execute('INSERT INTO images (repair_id, url) VALUES (?, ?)', [repairId, url])
      );
      await Promise.all(imagePromises);
    }

    await logAction(req.user.id, repairId, 'created_repair');
    res.status(201).json({ message: 'Repair request submitted successfully!', repairId });
  } catch (error) {
    console.error('Error creating repair request:', error);
    res.status(500).json({ message: 'Internal Server Error' });
  }
});

app.get('/api/repairs', authenticateToken, async (req, res) => {
  const { status, search } = req.query;
  let sql = 'SELECT * FROM repairs';
  const params = [];
  let whereClause = [];

  if (status) {
    whereClause.push('status = ?');
    params.push(status);
  }
  if (search) {
    whereClause.push('(r.title LIKE ? OR r.description LIKE ? OR d.name LIKE ? OR d.serial_number LIKE ?)');
    params.push(`%${search}%`);
    params.push(`%${search}%`);
    params.push(`%${search}%`);
    params.push(`%${search}%`);
  }

  if (whereClause.length > 0) {
    sql += ' WHERE ' + whereClause.join(' AND ');
  }
  sql += ' ORDER BY r.created_at DESC';

  try {
    const [rows] = await pool.execute(sql, params);
    res.status(200).json(rows);
  } catch (error) {
    console.error('Error fetching repair requests:', error);
    res.status(500).json({ message: 'Internal Server Error' });
  }
});

// GET a single repair (with device details)
app.get('/api/repairs/:id', authenticateToken, async (req, res) => {
  const { id } = req.params;
  try {
    const [repairs] = await pool.execute(`
            SELECT r.*, d.name AS device_name, d.serial_number, d.location
            FROM repairs r
            LEFT JOIN devices d ON r.device_id = d.device_id
            WHERE r.repair_id = ?`,
      [id]
    );
    if (repairs.length === 0) {
      return res.status(404).json({ message: 'Repair ticket not found.' });
    }
    const [images] = await pool.execute('SELECT url FROM images WHERE repair_id = ?', [id]);
    const repair = repairs[0];
    repair.images = images.map(img => img.url);
    res.status(200).json(repair);
  } catch (error) {
    console.error('Error fetching repair details:', error);
    res.status(500).json({ message: 'Internal Server Error' });
  }
});

app.put('/api/repairs/:id', authenticateToken, authorizeRole(['technician', 'admin']), async (req, res) => {
  const { id } = req.params;
  const { status } = req.body;

  try {
    const [result] = await pool.execute(
      'UPDATE repairs SET status = ?, updated_at = CURRENT_TIMESTAMP WHERE repair_id = ?',
      [status, id]
    );
    await logAction(req.user.id, id, `updated_status_to_${status}`);

    if (result.affectedRows === 0) {
      return res.status(404).json({ message: 'Repair ticket not found.' });
    }

    const [repairs] = await pool.execute('SELECT * FROM repairs WHERE repair_id = ?', [id]);
    if (repairs.length === 0) {
      return res.status(404).json({ message: 'Repair ticket not found.' });
    }

    const [images] = await pool.execute('SELECT url FROM images WHERE repair_id = ?', [id]);
    const repair = repairs[0];
    repair.images = images.map(img => img.url);
    res.status(200).json(repair);

    // ส่งแจ้งเตือนแบบเรียลไทม์
    io.emit('status_update', { repairId: id, newStatus: status });

    res.status(200).json({ message: 'Repair status updated successfully!' });
  } catch (error) {
    console.error('Error updating repair status:', error);
    res.status(500).json({ message: 'Internal Server Error' });
  }
});

app.delete('/api/repairs/:id', authenticateToken, authorizeRole(['admin']), async (req, res) => {
  const { id } = req.params;

  try {
    const [result] = await pool.execute('DELETE FROM repairs WHERE repair_id = ?', [id]);
    await logAction(req.user.id, id, 'deleted_repair');

    if (result.affectedRows === 0) {
      return res.status(404).json({ message: 'Repair ticket not found.' });
    }

    res.status(200).json({ message: 'Repair ticket deleted successfully!' });
  } catch (error) {
    console.error('Error deleting repair ticket:', error);
    res.status(500).json({ message: 'Internal Server Error' });
  }
});

app.get('/api/logs', authenticateToken, authorizeRole(['admin']), async (req, res) => {
  try {
    const [rows] = await pool.execute(
      `SELECT l.timestamp, u.username, l.action, l.repair_id
             FROM logs l
             JOIN users u ON l.user_id = u.user_id
             ORDER BY l.timestamp DESC`
    );
    res.status(200).json(rows);
  } catch (error) {
    console.error('Error fetching logs:', error);
    res.status(500).json({ message: 'Internal Server Error' });
  }
});

app.get('/api/users', authenticateToken, authorizeRole(['admin']), async (req, res) => {
  try {
    const [users] = await pool.execute('SELECT user_id, username, email, role FROM users');
    res.status(200).json(users);
  } catch (error) {
    console.error('Error fetching users:', error);
    res.status(500).json({ message: 'Internal Server Error' });
  }
});

// UPDATE user role (Admin only)
app.put('/api/users/:id', authenticateToken, authorizeRole(['admin']), async (req, res) => {
  const { id } = req.params;
  const { role } = req.body;
  if (!role) {
    return res.status(400).json({ message: 'Role is required.' });
  }
  try {
    const [result] = await pool.execute(
      'UPDATE users SET role = ? WHERE user_id = ?',
      [role, id]
    );
    if (result.affectedRows === 0) {
      return res.status(404).json({ message: 'User not found.' });
    }
    res.status(200).json({ message: 'User role updated successfully!' });
  } catch (error) {
    console.error('Error updating user role:', error);
    res.status(500).json({ message: 'Internal Server Error' });
  }
});

// DELETE a user (Admin only)
app.delete('/api/users/:id', authenticateToken, authorizeRole(['admin']), async (req, res) => {
  const { id } = req.params;
  try {
    const [result] = await pool.execute('DELETE FROM users WHERE user_id = ?', [id]);
    if (result.affectedRows === 0) {
      return res.status(404).json({ message: 'User not found.' });
    }
    res.status(200).json({ message: 'User deleted successfully!' });
  } catch (error) {
    console.error('Error deleting user:', error);
    res.status(500).json({ message: 'Internal Server Error' });
  }
});

// POST a new device (Admin only)
app.post('/api/devices', authenticateToken, authorizeRole(['admin']), async (req, res) => {
  const { name, serial_number, location } = req.body; // เพิ่ม location
  if (!name || !serial_number || !location) { // ตรวจสอบ location ด้วย
    return res.status(400).json({ message: 'Name, Serial Number, and Location are required.' });
  }
  try {
    await pool.execute('INSERT INTO devices (name, serial_number, location) VALUES (?, ?, ?)', [name, serial_number, location]);
    res.status(201).json({ message: 'Device created successfully!' });
  } catch (error) {
    console.error('Error creating device:', error);
    if (error.code === 'ER_DUP_ENTRY') {
      return res.status(409).json({ message: 'Serial number already exists.' });
    }
    res.status(500).json({ message: 'Internal Server Error' });
  }
});

// อัปเดต Endpoint สำหรับอัปโหลดไฟล์ให้รองรับหลายไฟล์
app.post('/api/upload', authenticateToken, upload.array('images', 10), (req, res) => { // เปลี่ยนเป็น array
  try {
    if (!req.files || req.files.length === 0) {
      return res.status(400).json({ message: 'No files uploaded.' });
    }
    const urls = req.files.map(file => `/uploads/${file.filename}`);
    res.status(200).json({ urls });
  } catch (error) {
    console.error('Error uploading files:', error);
    res.status(500).json({ message: 'Internal Server Error' });
  }
});

app.listen(port, () => {
  console.log(`Server is running on port ${port} 🚀`);
});