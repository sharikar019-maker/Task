const express = require("express");
const mongoose = require("mongoose");
const jwt = require("jsonwebtoken");
const bcrypt = require("bcryptjs");

const app = express();
app.use(express.json());


const JWT_SECRET = "secret123"; 


mongoose
  .connect("mongodb://127.0.0.1:27017/userapp")
  .then(() => console.log("MongoDB connected"))
  .catch((err) => console.log(err));


const adminSchema = new mongoose.Schema({
  username: String,
  password: String,
});

const userSchema = new mongoose.Schema({
  name: String,
  email: String,
  username: String,
});

const Admin = mongoose.model("Admin", adminSchema);
const User = mongoose.model("User", userSchema);


const auth = (req, res, next) => {
  const token = req.headers.authorization;

  if (!token) {
    return res.json({ message: "No token provided" });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.admin = decoded;
    next();
  } catch (err) {
    res.json({ message: "Invalid token" });
  }
};




app.post("/register", async (req, res) => {
  const { username, password } = req.body;

  const hashedPassword = await bcrypt.hash(password, 10);

  const admin = new Admin({
    username,
    password: hashedPassword,
  });

  await admin.save();

  res.json({ message: "Admin registered" });
});


app.post("/login", async (req, res) => {
  const { username, password } = req.body;

  const admin = await Admin.findOne({ username });

  if (!admin) {
    return res.json({ message: "Admin not found" });
  }

  const isMatch = await bcrypt.compare(password, admin.password);

  if (!isMatch) {
    return res.json({ message: "Wrong password" });
  }

  const token = jwt.sign({ id: admin._id }, JWT_SECRET);

  res.json({ message: "Login successful", token });
});


app.post("/users", auth, async (req, res) => {
  const { name, email, username } = req.body;

  const user = new User({ name, email, username });

  await user.save();

  res.json({ message: "User created", user });
});


app.get("/users", auth, async (req, res) => {
  const users = await User.find();
  res.json(users);
});


app.get("/users/:id", auth, async (req, res) => {
  const user = await User.findById(req.params.id);

  if (!user) {
    return res.json({ message: "User not found" });
  }

  res.json(user);
});


app.put("/users/:id", auth, async (req, res) => {
  const updatedUser = await User.findByIdAndUpdate(
    req.params.id,
    req.body,
    { new: true }
  );

  res.json({ message: "User updated", updatedUser });
})

app.delete("/users/:id", auth, async (req, res) => {
  await User.findByIdAndDelete(req.params.id);

  res.json({ message: "User deleted" });
});


app.listen(3000, () => {
  console.log("Server running on port 3000");
});