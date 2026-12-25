# def add(a,b):
#  return a+b
# def test__add():
#  assert add(2,3) == 5


# def test_add_negative():
#     assert add(-2, -3) == -5


# def test_add_zero():
#     assert add(5, 0) == 5
import pytest
# @pytest.mark.parametrize(
#         "a,b,exp",[(5,4,1),(4,5,-1),(5,5,0),(-4,-5,1)]
# )
# def test_new(a,b,exp):
#     assert a-b==exp
# def sub(a,b):
#     return a-b
# def numbers(a,b):
#     return (a,b)
# def test_sub1():
#     assert sub(*numbers(2, 3))==-1
# def test_sub2():
#     assert sub(*numbers(3,2))==1
# def test_sub3():
#     assert sub(*numbers(3,3))==0
# def div(a,b):
#     return a/b
# def test_excep():
#     with pytest.raises(ZeroDivisionError):
#        div(10,0)
# import pytest


# @pytest.fixture
# def sample():
#     print("Setting up")

#     yield 10

#     print("Cleaning up")


# def test_sample(sample):
#     assert sample == 10
# def test_file_creation(tmp_path):
#     file = tmp_path / "message.txt"

#     # file.write_text("Hello")

#     # assert file.exists()
#     # assert file.read_text() == "Hello"
#     file = tmp_path / "message.txt"


#     print(file.exists())  # False

#     file.write_text("Hello")

#     print(file.exists())  # True
import sys


def send_over_network(message):
    return "Message sent"


def send_message(message):
    return send_over_network(message)


def test_send_message(monkeypatch):

    def fake_network(message):
        return "Network unavailable"

    monkeypatch.setattr(
        sys.modules[__name__],
        "send_over_network",
        fake_network
    )

    result = send_message("Hello")

    assert result == "Network unavailable"
