import express from 'express';
import bcrypt from 'bcrypt';
import jwt from 'jsonwebtoken';

const app = express();
app.use(express.json());

const SECRET_KEY = "your-secret-key"; 
const users = [];


app.post('/api/register', async (req, res) => {
  const { username, password } = req.body;
  const hashedPassword = await bcrypt.hash(password, 10);
  users.push({ id: users.length + 1, username, password: hashedPassword });
  res.status(201).json({ message: 'Пользователь создан: ' + username });
});


app.post('/api/login', async (req, res) => {
  const { username, password } = req.body;
  const user = users.find(u => u.username === username);
  if (!user) return res.status(401).json({ error: 'Неверный логин или пароль' });

  const isPasswordValid = await bcrypt.compare(password, user.password);
  if (!isPasswordValid) return res.status(401).json({ error: 'Неверный логин или пароль' });

  const token = jwt.sign({ userId: user.id, username: user.username }, SECRET_KEY, { expiresIn: '1h' });
  res.json({ token });
});


const authJWT = (req, res, next) => {
  if (!req.headers.authorization)
    return res.status(401).json({ error: "Нет доступа. Не авторизован!" });
  const token = req.headers.authorization.split(' ')[1];
  jwt.verify(token, SECRET_KEY, (err, decoded) => {
    if (err) return res.status(403).json({ error: "Token не действителен!" });
    req.user = decoded;
    next();
  });
};


app.get('/api/profile', authJWT, (req, res) => {
  res.json({ message: "Это защищенные данные", user: req.user });
});

app.listen(3000, () => console.log('Server running on port 3000'));